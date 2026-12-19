#!/usr/bin/env bun
/**
 * The plugin matrix's live tier on a control plane, in its own sandboxes: for each profile a
 * config names, one profile run (the profile's `[endpoint]`, whose task is children.ts) submitted
 * with a run key, waited for, and its events read back; then all of them as one run, and its
 * report (report.ts): the film, each cell's time and cost, a timeline of its steps.
 *
 *   bun test/matrix/control.ts --config matrix.json [--sbxctl REF] [--out report.html] [--no-video]
 *
 * --sbxctl: the commit or branch each run takes children.ts from, over the config's.
 *
 * Nothing here holds a provider's credentials, nor a person's: only the run keys, which can do no
 * more than start that one task on those profiles. They come from the variable the config names
 * (`keyEnv`, as a CI job has them), or else from the AWS secret it names (`keySecret`), which a
 * person's machine and their sandboxes read with their own AWS sign-in. keys.ts makes them.
 * Which profiles, on which providers, with which plugins, is the config's (`defineMatrix`), kept
 * wherever the control plane's setup is.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"
import { parseArgs } from "node:util"
import type { CellResult, MatrixEvent, MatrixInfo } from "./events.ts"
import { PROVIDER_NAMES } from "./probes.ts"

export interface MatrixProfile {
  /** The profile on the control plane: its plugins are the stack. */
  readonly profile: string
  /** The stack's id in the report, and its name and one line about it. */
  readonly stack: string
  readonly name?: string
  readonly about?: string
  /** Which of the profile's providers to make a sandbox on, one each. */
  readonly providers: ReadonlyArray<string>
  /** The plugins to look at inside each (probes.ts says how). */
  readonly plugins: ReadonlyArray<string>
  /** The size the profile's sandboxes are, for what they cost. */
  readonly resources?: { readonly cpu: number; readonly memoryMiB: number }
}

export interface MatrixConfig {
  /** The control plane's address, as `https://sbx.example.com`. */
  readonly url: string
  /**
   * The environment variable that holds the run keys: a JSON object of each profile's key
   * (`{"matrix-agents": "sbxrun_…"}`), a control plane taking a key for one profile only; or one
   * key, for a config of one profile.
   */
  readonly keyEnv?: string
  /**
   * Where the run keys are kept when that variable isn't set: an AWS Secrets Manager secret whose
   * value is the same JSON object, read with this machine's AWS sign-in (`profile`, or the
   * default one; in a sandbox, its role). keys.ts writes it.
   */
  readonly keySecret?: { readonly name: string; readonly region?: string; readonly profile?: string }
  /** The sbxctl commit or branch each run takes children.ts from; default main. */
  readonly sbxctl?: string
  readonly profiles: ReadonlyArray<MatrixProfile>
}

export const defineMatrix = (config: MatrixConfig): MatrixConfig => config

type Run = { readonly id: string; readonly status: string; readonly error?: string | null; readonly outputs?: Record<string, string>; readonly statusUrl?: string }

const DONE = new Set(["succeeded", "failed", "cancelled"])

/** One profile run: submitted, waited for, and its events. A run that ends without them says why. */
export const runProfile = async (
  config: MatrixConfig,
  entry: MatrixProfile,
  key: string,
  options: { readonly say?: (line: string) => void; readonly fetch?: typeof fetch; readonly pollMs?: number; readonly timeoutMs?: number } = {},
): Promise<{ readonly events: MatrixEvent[]; readonly error?: string; readonly ms: number; readonly at: string }> => {
  const http = options.fetch ?? fetch
  const say = options.say ?? (() => {})
  const at = new Date().toISOString()
  const t0 = Date.now()
  const base = config.url.replace(/\/+$/, "")
  const headers = { authorization: `Bearer ${key}`, "content-type": "application/json" }
  const input = {
    sbxctl: config.sbxctl ?? "main",
    stack: entry.stack,
    ...(entry.name ? { name: entry.name } : {}),
    ...(entry.about ? { about: entry.about } : {}),
    providers: entry.providers,
    plugins: entry.plugins,
    ...(entry.resources ? { resources: entry.resources } : {}),
  }
  const submitted = await http(`${base}/v1/profiles/${encodeURIComponent(entry.profile)}/runs`, {
    method: "POST",
    headers,
    body: JSON.stringify({ key: `matrix-${entry.stack}-${t0}`, input }),
  })
  const first = (await submitted.json().catch(() => ({}))) as Run
  if (!submitted.ok || !first.id) return { events: [], error: `the control plane did not take the run of ${entry.profile}: ${submitted.status} ${first.error ?? ""}`.trim(), ms: Date.now() - t0, at }
  say(`${entry.profile}: run ${first.id} in ${first.statusUrl ? "sandbox" : ""} ${(first as { sandbox?: string }).sandbox ?? ""}`.replace(/\s+/g, " ").trim())
  const statusUrl = `${base}${first.statusUrl ?? `/v1/profiles/${encodeURIComponent(entry.profile)}/runs/${first.id}`}`
  const deadline = t0 + (options.timeoutMs ?? 60 * 60_000)
  let last: Run = first
  while (!DONE.has(last.status)) {
    if (Date.now() > deadline) return { events: [], error: `${entry.profile}: no end after ${Math.round((Date.now() - t0) / 60_000)} min (run ${first.id})`, ms: Date.now() - t0, at }
    await new Promise((r) => setTimeout(r, options.pollMs ?? 10_000))
    const res = await http(statusUrl, { headers })
    if (!res.ok) continue
    const now = (await res.json()) as Run
    if (now.status !== last.status) say(`${entry.profile}: ${now.status}`)
    last = now
  }
  const text = last.outputs?.["events.jsonl"]
  const events = text
    ? text
        .split("\n")
        .filter((l) => l.trim().startsWith("{"))
        .map((l) => JSON.parse(l) as MatrixEvent)
    : []
  const error = last.status !== "succeeded" ? `the run ${last.status}${last.error ? `: ${last.error}` : ""}` : !events.some((e) => e.type === "cell") ? ((events[0] as { error?: string } | undefined)?.error ?? "the run made no cells") : undefined
  return { events, ...(error ? { error } : {}), ms: Date.now() - t0, at }
}

/**
 * Several runs as one: their cells on one clock (each run's own begins when it was submitted),
 * the providers and stacks of all, and a failed cell for each provider of a run that came back
 * without its own.
 */
export const mergeRuns = (
  config: MatrixConfig,
  runs: ReadonlyArray<{ readonly entry: MatrixProfile; readonly events: ReadonlyArray<MatrixEvent>; readonly error?: string; readonly ms: number; readonly at: string }>,
): MatrixEvent[] => {
  const starts = runs.map((r) => Date.parse((r.events.find((e) => e.type === "begin") as { at?: string } | undefined)?.at ?? r.at))
  const zero = Math.min(...starts, Date.now())
  const providers = [...new Set(config.profiles.flatMap((p) => p.providers))]
  const info: MatrixInfo = {
    tier: "live",
    title: "sbxctl / plugin matrix, live",
    providers: providers.map((p) => ({ id: p, name: PROVIDER_NAMES[p]?.name ?? p, mark: PROVIDER_NAMES[p]?.mark ?? p, capabilities: [] })),
    stacks: config.profiles.map((p) => ({ id: p.stack, name: p.name ?? p.stack, about: p.about ?? `profile ${p.profile}`, plugins: [...p.plugins] })),
    cells: config.profiles.reduce((n, p) => n + p.providers.length, 0),
    ids: providers.flatMap((pr) => config.profiles.filter((p) => p.providers.includes(pr)).map((p) => `${pr}/${p.stack}`)),
  }
  const out: Array<{ t: number; event: MatrixEvent }> = []
  runs.forEach((run, i) => {
    const off = starts[i]! - zero
    const seen = new Set<string>()
    for (const e of run.events) {
      if (e.type === "cell-start") out.push({ t: e.t + off, event: { ...e, t: e.t + off } })
      else if (e.type === "check") out.push({ t: e.check.t + off, event: { ...e, check: { ...e.check, t: e.check.t + off } } })
      else if (e.type === "cell") {
        seen.add(e.cell.id)
        const cell: CellResult = { ...e.cell, t0: e.cell.t0 + off, t1: e.cell.t1 + off, checks: e.cell.checks.map((k) => ({ ...k, t: k.t + off })) }
        out.push({ t: cell.t1, event: { type: "cell", cell } })
      }
    }
    // What the run never reported: each of its cells, failed, saying why.
    for (const provider of run.entry.providers) {
      const id = `${provider}/${run.entry.stack}`
      if (seen.has(id)) continue
      const t1 = off + run.ms
      const cell: CellResult = {
        id,
        provider,
        stack: run.entry.stack,
        status: "failed",
        t0: off,
        t1,
        plugins: run.entry.plugins.map((p) => ({ id: p, factory: p, state: "waiting" })),
        checks: [{ id: "run", label: `the run on profile ${run.entry.profile}`, ok: false, detail: run.error ?? "it reported nothing of this cell", t: t1 }],
      }
      out.push({ t: off, event: { type: "cell-start", id, t: off } }, { t: t1, event: { type: "cell", cell } })
    }
  })
  out.sort((a, b) => a.t - b.t)
  const cells = out.filter((x) => x.event.type === "cell").map((x) => (x.event as Extract<MatrixEvent, { type: "cell" }>).cell)
  const failed = cells.filter((c) => c.status === "failed").length
  const ms = Math.max(0, ...cells.map((c) => c.t1))
  return [
    { type: "begin", at: new Date(zero).toISOString(), ...info },
    ...out.map((x) => x.event),
    { type: "end", ms, passed: cells.length - failed, failed, checks: cells.reduce((n, c) => n + c.checks.length, 0), coverage: [] },
  ]
}

/** A run key: `sbxrun_` and 43 more characters. */
export const isRunKey = (key: unknown): key is string => typeof key === "string" && /^sbxrun_[A-Za-z0-9_-]{43}$/.test(key)

/**
 * Each profile's run key, from what the key variable holds: a JSON object by profile, or one key
 * for a config of one profile; or from the fields of the key secret. Anything but a run key is
 * refused.
 */
export const keysOf = (value: string | Readonly<Record<string, unknown>>, config: MatrixConfig): ((profile: string) => string | undefined) => {
  const good = isRunKey
  const text = typeof value === "string" ? value.trim() : ""
  if (typeof value !== "string" || text.startsWith("{")) {
    const map = typeof value === "string" ? (JSON.parse(text) as Record<string, unknown>) : value
    for (const [profile, key] of Object.entries(map)) if (!good(key)) throw new Error(`the key for ${profile} is not a run key (sbxrun_…)`)
    return (profile) => map[profile] as string | undefined
  }
  if (!text) return () => undefined
  if (!good(text)) throw new Error("not a run key (sbxrun_…), nor a JSON object of them by profile")
  if (config.profiles.length > 1) throw new Error("one key for several profiles: a control plane takes a key for one profile only, so give a JSON object of each profile's key")
  return () => text
}

const loadConfig = async (file: string): Promise<MatrixConfig> => {
  const raw = file.endsWith(".json") ? JSON.parse(readFileSync(file, "utf8")) : ((await import(file)) as { default?: unknown }).default
  const c = raw as Partial<MatrixConfig> | undefined
  if (!c || typeof c.url !== "string" || !/^https?:\/\//.test(c.url) || !Array.isArray(c.profiles) || !c.profiles.length) {
    throw new Error(`${file}: { url: "https://…", profiles: [{ profile, stack, providers, plugins }, …] }`)
  }
  for (const p of c.profiles) {
    if (!p || typeof p.profile !== "string" || typeof p.stack !== "string" || !Array.isArray(p.providers) || !Array.isArray(p.plugins)) throw new Error(`${file}: each profile has profile, stack, providers and plugins`)
  }
  if (c.keySecret !== undefined && (typeof c.keySecret !== "object" || typeof c.keySecret.name !== "string" || !c.keySecret.name)) throw new Error(`${file}: keySecret is { name, region?, profile? }`)
  return c as MatrixConfig
}

/** A matrix config from a file: JSON, or a module whose default export is one (defineMatrix). */
export const readConfig = loadConfig

if (import.meta.main) {
  const { values } = parseArgs({
    args: Bun.argv.slice(2),
    strict: true,
    options: { config: { type: "string" }, sbxctl: { type: "string" }, out: { type: "string" }, "no-video": { type: "boolean" }, help: { type: "boolean", short: "h" } },
  })
  if (values.help || !values.config) {
    console.error(readFileSync(import.meta.path, "utf8").split("\n").slice(2, 15).map((l) => l.replace(/^ \* ?/, "")).join("\n"))
    process.exit(values.help ? 0 : 2)
  }
  const say = (line: string) => console.error(`matrix: ${line}`)
  const at = (p: string) => (isAbsolute(p) ? p : resolve(process.cwd(), p))
  const loaded = await loadConfig(at(values.config))
  if (values.sbxctl !== undefined && !/^[A-Za-z0-9._/-]{1,100}$/.test(values.sbxctl)) {
    say(`--sbxctl is a commit or a branch, not ${JSON.stringify(values.sbxctl)}`)
    process.exit(2)
  }
  const config: MatrixConfig = values.sbxctl ? { ...loaded, sbxctl: values.sbxctl } : loaded
  const keyEnv = config.keyEnv ?? "SBX_MATRIX_RUN_KEY"
  const fromEnv = (process.env[keyEnv] ?? "").trim()
  const secret = config.keySecret
  const where = fromEnv || !secret ? keyEnv : `the secret ${secret.name}`
  let keys: (profile: string) => string | undefined
  try {
    if (fromEnv || !secret) keys = keysOf(fromEnv, config)
    else {
      const { awsSecrets } = await import("../../src/secrets/aws.ts")
      const read = awsSecrets({ ...(secret.region ? { region: secret.region } : {}), ...(secret.profile ? { profile: secret.profile } : {}) })
      keys = keysOf(await read.read(secret.name), config)
      say(`run keys from ${read.description}, ${secret.name}`)
    }
  } catch (cause) {
    say(`${where}: ${cause instanceof Error ? cause.message : String(cause)}`)
    process.exit(1)
  }
  const missing = config.profiles.filter((p) => !keys(p.profile)).map((p) => p.profile)
  if (missing.length) {
    const how = secret ? `set ${keyEnv}, or keep them in the secret ${secret.name} (keys.ts --to secret)` : `set ${keyEnv} to {"<profile>": "sbxrun_…", …}`
    say(`no run key for ${missing.join(", ")} in ${where}: ${how}, each key the one whose digest that profile's admin registered`)
    process.exit(1)
  }
  say(`${config.profiles.length} profile runs on ${config.url}`)
  const runs = await Promise.all(config.profiles.map(async (entry) => ({ entry, ...(await runProfile(config, entry, keys(entry.profile)!, { say })) })))
  for (const r of runs) if (r.error) say(`${r.entry.profile}: ${r.error}`)
  const events = mergeRuns(config, runs)
  const out = at(values.out ?? join(mkdtempSync(join(tmpdir(), "sbx-matrix-control-")), "matrix-live.html"))
  const eventsFile = out.replace(/\.html?$/, "") + ".jsonl"
  writeFileSync(eventsFile, events.map((e) => JSON.stringify(e)).join("\n") + "\n")
  say(`wrote ${eventsFile}`)
  const report = spawnSync("bun", [join(import.meta.dir, "report.ts"), "--from", eventsFile, "--out", out, ...(values["no-video"] ? ["--no-video"] : [])], { stdio: "inherit" })
  const end = events.at(-1) as Extract<MatrixEvent, { type: "end" }>
  say(`${end.passed + end.failed} cells: ${end.passed} passed, ${end.failed} failed`)
  process.exit(end.failed || report.status ? 1 : 0)
}
