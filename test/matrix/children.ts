#!/usr/bin/env bun
/**
 * The plugin matrix's live tier from inside a sandbox: what a profile run (`[endpoint]`) does on
 * a control plane, with nothing but the sandbox's own identity. For each provider it is given it
 * spawns a child of this sandbox there (`sbx spawn --provider P`), looks inside it for each plugin
 * (`sbx run CHILD -- …`), writes a file, puts it to sleep, wakes it, reads the file back, and
 * removes it, whatever happened before. The child is in this sandbox's profile, so it has the
 * profile's plugins: the stack under test is the profile.
 *
 *   input ($SBX_INPUT): { stack, name?, about?, providers: ["modal", "nitro"], plugins: [...],
 *                         resources?: { cpu, memoryMiB } }
 *   output ($SBX_OUT/events.jsonl): the run's events, as `run.ts --events` prints them
 *
 * It always exits 0, so that the control plane keeps what it found (a run's files are kept only
 * when its command succeeds): a failed check is in the events.
 */
import { spawn } from "node:child_process"
import { appendFileSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { CellPlugin, CellResult, CheckResult, MatrixEvent, MatrixInfo } from "./events.ts"
import { probeOf, PROVIDER_NAMES } from "./probes.ts"

export interface ChildrenInput {
  readonly stack: string
  readonly name?: string
  readonly about?: string
  readonly providers: ReadonlyArray<string>
  readonly plugins: ReadonlyArray<string>
  readonly resources?: { readonly cpu: number; readonly memoryMiB: number }
}

export interface Ran {
  readonly code: number
  readonly out: string
  readonly err: string
  readonly ms: number
}

/** The sandbox's own `sbx`: a command on the control plane, as this sandbox. */
export type Sbx = (args: ReadonlyArray<string>, timeoutSeconds: number) => Promise<Ran>

export const guestSbx: Sbx = (args, timeoutSeconds) =>
  new Promise((done) => {
    const t0 = performance.now()
    const child = spawn("sbx", [...args], { stdio: ["ignore", "pipe", "pipe"] })
    let out = "", err = ""
    child.stdout.on("data", (d) => (out += d))
    child.stderr.on("data", (d) => (err += d))
    const killer = setTimeout(() => child.kill(), timeoutSeconds * 1000)
    child.on("error", (cause) => {
      clearTimeout(killer)
      done({ code: -1, out, err: `${err}${cause.message}`, ms: Math.round(performance.now() - t0) })
    })
    child.on("close", (code) => {
      clearTimeout(killer)
      done({ code: code ?? -1, out, err, ms: Math.round(performance.now() - t0) })
    })
  })

export const validInput = (raw: unknown): ChildrenInput => {
  const x = raw as Partial<ChildrenInput> | null
  if (!x || typeof x.stack !== "string" || !/^[a-z0-9-]{1,40}$/.test(x.stack)) throw new Error('the input names its stack: "stack", lowercase letters, digits and dashes')
  const words = (v: unknown, what: string) => {
    if (!Array.isArray(v) || !v.every((w) => typeof w === "string" && /^[a-z0-9_-]{1,40}$/.test(w))) throw new Error(`the input's "${what}" is a list of names`)
    return v as string[]
  }
  return {
    stack: x.stack,
    ...(typeof x.name === "string" ? { name: x.name.slice(0, 60) } : {}),
    ...(typeof x.about === "string" ? { about: x.about.slice(0, 200) } : {}),
    providers: words(x.providers, "providers"),
    plugins: words(x.plugins ?? [], "plugins"),
    ...(x.resources && typeof x.resources.cpu === "number" && typeof x.resources.memoryMiB === "number" ? { resources: { cpu: x.resources.cpu, memoryMiB: x.resources.memoryMiB } } : {}),
  }
}

export const runChildren = async (input: ChildrenInput, sbx: Sbx, emit: (event: MatrixEvent) => void): Promise<ReadonlyArray<CellResult>> => {
  const info: MatrixInfo = {
    tier: "live",
    title: "sbxctl / plugin matrix, live",
    providers: input.providers.map((p) => ({ id: p, name: PROVIDER_NAMES[p]?.name ?? p, mark: PROVIDER_NAMES[p]?.mark ?? p, capabilities: [] })),
    stacks: [{ id: input.stack, name: input.name ?? input.stack, about: input.about ?? "", plugins: [...input.plugins] }],
    cells: input.providers.length,
    ids: input.providers.map((p) => `${p}/${input.stack}`),
  }
  emit({ type: "begin", at: new Date().toISOString(), ...info })
  const start = performance.now()
  const now = () => Math.round(performance.now() - start)
  const why = (r: Ran) => `${r.code === -1 ? "stopped" : `exit ${r.code}`}: ${(r.err || r.out).trim().split("\n").slice(-3).join(" / ").slice(0, 400)}`

  const one = async (provider: string): Promise<CellResult> => {
    const id = `${provider}/${input.stack}`
    const t0 = now()
    emit({ type: "cell-start", id, t: t0 })
    const checks: CheckResult[] = []
    const check = (cid: string, label: string, ok: boolean, detail?: string, plugin?: string) => {
      const result: CheckResult = { id: cid, label, ok, ...(plugin ? { plugin } : {}), ...(detail ? { detail } : {}), t: now() }
      checks.push(result)
      emit({ type: "check", id, check: result })
      return ok
    }
    const states = new Map<string, CellPlugin["state"]>(input.plugins.map((p) => [p, "waiting"]))
    let failed = false
    let name = ""
    /** Every step but the removal, which follows it whatever happened. */
    const steps = async () => {
      const made = await sbx(["spawn", "--provider", provider, "--json"], 40 * 60)
      try {
        name = (JSON.parse(made.out) as { sandbox?: { name?: string } }).sandbox?.name ?? ""
      } catch {
        // Not made: why is in what it said.
      }
      if (!check("created", "made and booted", made.code === 0 && name !== "", made.code === 0 && name ? `${name}, ${(made.ms / 1000).toFixed(1)} s` : why(made))) {
        failed = true
        return
      }
      const run = (command: string, seconds = 180) => sbx(["run", name, "--timeout", String(seconds), "--", "bash", "-lc", command], seconds + 60)
      for (const plugin of input.plugins) {
        const probe = probeOf(plugin)
        const r = await run(probe.command, 120)
        const ok = check(`plugin:${plugin}`, probe.label, r.code === 0, r.code === 0 ? r.out.trim().split("\n")[0]?.slice(0, 120) || undefined : why(r), plugin)
        states.set(plugin, ok ? "counts" : "failed")
        if (!ok) failed = true
      }
      const wrote = await run("echo kept > /work/.matrix-kept")
      if (!check("wrote", "a file written", wrote.code === 0, wrote.code === 0 ? undefined : why(wrote))) failed = true
      const slept = await sbx(["sleep", name, "--json"], 10 * 60)
      if (!check("slept", "slept", slept.code === 0, slept.code === 0 ? `${(slept.ms / 1000).toFixed(1)} s` : why(slept))) {
        failed = true
        return
      }
      const woke = await sbx(["up", name, "--json"], 20 * 60)
      if (!check("woke", "woke", woke.code === 0, woke.code === 0 ? `${(woke.ms / 1000).toFixed(1)} s` : why(woke))) {
        failed = true
        return
      }
      const kept = await run("cat /work/.matrix-kept")
      if (!check("kept", "the file is still there", kept.code === 0 && kept.out.trim() === "kept", kept.code === 0 ? kept.out.trim().slice(0, 80) : why(kept))) failed = true
    }
    try {
      await steps()
    } catch (cause) {
      failed = true
      check("error", "the run went on", false, cause instanceof Error ? cause.message : String(cause))
    }
    if (name) {
      const rm = await sbx(["rm", name, "--force", "--json"], 10 * 60)
      if (!check("removed", "removed", rm.code === 0, rm.code === 0 ? `${(rm.ms / 1000).toFixed(1)} s` : why(rm))) failed = true
    }
    const cell = result()
    emit({ type: "cell", cell })
    return cell
    function result(): CellResult {
      return {
        id,
        provider,
        stack: input.stack,
        status: failed ? "failed" : "planned",
        t0,
        t1: now(),
        plugins: input.plugins.map((p) => ({ id: p, factory: p, state: states.get(p)! })),
        checks: [...checks],
        ...(input.resources ? { resources: input.resources } : {}),
      }
    }
  }

  const cells: CellResult[] = []
  // One child on each provider at once: the profile's max_children bounds how many.
  await Promise.all(
    input.providers.map(async (p) => {
      cells.push(await one(p))
    }),
  )
  const failed = cells.filter((c) => c.status === "failed").length
  emit({ type: "end", ms: now(), passed: cells.length - failed, failed, checks: cells.reduce((n, c) => n + c.checks.length, 0), coverage: [] })
  return cells
}

if (import.meta.main) {
  const out = process.env.SBX_OUT ?? "."
  const events = join(out, "events.jsonl")
  writeFileSync(events, "")
  const emit = (event: MatrixEvent) => appendFileSync(events, `${JSON.stringify(event)}\n`)
  try {
    const input = validInput(JSON.parse(readFileSync(process.env.SBX_INPUT ?? "/dev/stdin", "utf8")))
    await runChildren(input, guestSbx, emit)
  } catch (cause) {
    // What went wrong before any cell: a run of no cells that says why, still a result.
    const message = cause instanceof Error ? cause.message : String(cause)
    console.error(`matrix: ${message}`)
    writeFileSync(events, `${JSON.stringify({ type: "begin", at: new Date().toISOString(), tier: "live", title: "sbxctl / plugin matrix, live", providers: [], stacks: [], cells: 0, ids: [], error: message })}\n${JSON.stringify({ type: "end", ms: 0, passed: 0, failed: 0, checks: 0, coverage: [] })}\n`)
  }
  process.exit(0)
}
