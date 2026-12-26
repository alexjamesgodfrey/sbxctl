#!/usr/bin/env bun
/**
 * Runs the cases with Claude Code itself (`claude -p`, on whatever it is signed in with) and scores
 * them. See README.md.
 *
 *   bun test/agent/eval/run.ts                          every case, once, this checkout
 *   bun test/agent/eval/run.ts ports-table up-quiet     some
 *     --sbx DIR          the checkout to test (a worktree of another version)
 *     --claude-md FILE   --system FILE     what the agent is told besides (default: prompts/)
 *     --skill case|installed|missing      --model M      --trials N      --jobs N
 *     --held-out | --all                   the held-out cases, or both kinds
 *     --out DIR          where results go (default: a new directory under $TMPDIR)
 *     --keep             leave each trial's world there, to look into
 *     --oracle           no agent: each case's own solution, which has to pass
 *   bun test/agent/eval/run.ts compare A B    two results, case by case
 */
import { randomBytes } from "node:crypto"
import { appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parseArgs } from "node:util"
import { parse } from "smol-toml"
import { bundle } from "./bundle.ts"
import { CASES, type Case, type Run } from "./cases.ts"
import { command, confined, copyWorld, inOne, makeWorld, stopAll, WORLDS, type Variant, type World } from "./world.ts"

const HERE = import.meta.dir
/** `--keep`: leave the worlds there (/private/tmp/ada-*) to look into. One that failed to run is always kept. */
let keepWorlds = false
interface Trial { case: string; trial: number; model: string; pass: boolean; score: number; checks: Record<string, boolean>; calls: number; turns: number; seconds: number; cost: number; world: string; error?: string }

const lines = (text: string) => text.split("\n").flatMap((l) => { try { return l.trim() ? [JSON.parse(l)] : [] } catch { return [] } })

/** The parts of Claude Code's stream that say what the agent did. */
const read = (stream: string) => {
  const tools: Array<Run["tools"][number] & { id: string }> = []
  let answer = "", turns = 0, cost = 0, ended = false, failed: string | undefined
  for (const event of lines(stream)) {
    for (const block of Array.isArray(event.message?.content) ? event.message.content : []) {
      if (block.type === "tool_use") tools.push({ id: block.id, name: block.name, input: block.input ?? {}, output: "", error: false })
      if (block.type === "tool_result") {
        const tool = tools.find((t) => t.id === block.tool_use_id) as { output: string; error: boolean } | undefined
        if (!tool) continue
        tool.output = typeof block.content === "string" ? block.content : (block.content ?? []).map((c: any) => c.text ?? "").join("\n")
        tool.error = Boolean(block.is_error)
      }
    }
    if (event.type === "result") {
      ended = true
      answer = event.result ?? ""
      turns = event.num_turns ?? 0
      cost = event.total_cost_usd ?? 0
      if (event.is_error) failed = `claude: ${event.subtype} ${String(event.result ?? "").slice(0, 200)}`
    }
  }
  return { tools, answer, turns, cost, failed: failed ?? (ended ? undefined : "claude ended without a result") }
}

const after = async (world: World, variant: Variant, of: Pick<Run, "tools" | "answer">): Promise<Run> => {
  const log = join(world.dir, "log/sbx.jsonl")
  const sbx = existsSync(log) ? lines(readFileSync(log, "utf8")) : []
  const [ls, check] = await inOne(world, variant, [["ls", "--json"], ["config", "check"]])
  let config: any = null
  try { config = parse(readFileSync(join(world.dir, "config/config.toml"), "utf8")) } catch {}
  return {
    ...of, sbx, config, configOk: check!.exit === 0,
    sandboxes: JSON.parse(ls!.stdout || '{"sandboxes":[]}').sandboxes,
    file: (path) => { try { return readFileSync(join(world.dir, path), "utf8") } catch { return undefined } },
  }
}

const tell = (run: Run) => run.tools.map((t) => `${t.name === "Bash" ? `$ ${t.input.command}` : `${t.name} ${JSON.stringify(t.input).slice(0, 600)}`}\n${t.error ? "(error) " : ""}${t.output.slice(0, 1500)}`).join("\n\n") + `\n\n==== answer\n${run.answer}\n`

/** Each case's world, made once for a run. */
const worlds = new Map<string, Promise<World>>()
const newPath = () => join(WORLDS, `ada-${randomBytes(4).toString("hex")}`)
const seeded = (c: Case, variant: Variant): Promise<World> => {
  const made = worlds.get(c.id) ?? makeWorld(newPath(), c, variant)
  made.catch(() => {})
  worlds.set(c.id, made)
  return made
}

const attempt = async (c: Case, trial: number, model: string, variant: Variant, out: string, oracle: boolean): Promise<Trial> => {
  // An agent sees this path in what sbx prints, so it says nothing of the case or of a test.
  const at = newPath()
  const started = Date.now()
  const base = { case: c.id, trial, model, world: at }
  let keep = keepWorlds
  try {
    const world = copyWorld(await seeded(c, variant), at)
    const began = Date.now()
    let got: ReturnType<typeof read>
    if (oracle) {
      const r = await command(confined(world, ["/bin/bash", "-c", c.solution]), { cwd: world.cwd, env: world.env, timeoutMs: 120_000 })
      got = { tools: [{ id: "", name: "Bash", input: { command: c.solution }, output: r.stdout + r.stderr, error: false }], answer: c.says ?? "", turns: 0, cost: 0, failed: undefined }
    } else {
      const auth = Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(ANTHROPIC_(BASE_URL|AUTH_TOKEN|API_KEY)|CLAUDE_CODE_OAUTH_TOKEN)$/.test(k))) as Record<string, string>
      const r = await command(confined(world, [
        Bun.which("claude")!, "-p", "--model", model, "--output-format", "stream-json", "--verbose",
        "--permission-mode", "bypassPermissions", "--append-system-prompt", variant.system, "--strict-mcp-config", "--disallowedTools", "WebSearch,WebFetch,Agent,Task,Workflow",
      ]), { cwd: world.cwd, env: { ...world.env, ...auth, DISABLE_AUTOUPDATER: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" }, stdin: c.prompt, timeoutMs: 600_000 })
      // The sign-in is in its environment, so an agent can print it: it is in nothing that is kept.
      for (const secret of [auth.ANTHROPIC_AUTH_TOKEN, auth.ANTHROPIC_API_KEY, auth.CLAUDE_CODE_OAUTH_TOKEN]) if (secret) r.stdout = r.stdout.replaceAll(secret, "<sign-in>")
      writeFileSync(join(out, "transcripts", `${c.id}-${trial}.jsonl`), r.stdout)
      got = read(r.stdout)
      if (got.failed) throw new Error(`${r.timedOut ? "timed out; " : ""}${got.failed} ${r.stderr.slice(-300)}`)
    }
    const run = await after(world, variant, got)
    const checks = c.checks(run)
    const held = Object.values(checks)
    writeFileSync(join(out, "transcripts", `${c.id}-${trial}.txt`), `${c.prompt}\n\n${tell(run)}\n${JSON.stringify(checks, null, 1)}\n`)
    return { ...base, pass: held.every(Boolean), score: held.filter(Boolean).length / held.length, checks, calls: run.sbx.length, turns: got.turns, seconds: Math.round((Date.now() - began) / 1000), cost: got.cost }
  } catch (cause) {
    keep = true
    return { ...base, pass: false, score: 0, checks: {}, calls: 0, turns: 0, seconds: Math.round((Date.now() - started) / 1000), cost: 0, error: (cause as Error).message.slice(0, 500) }
  } finally {
    if (!keep) rmSync(at, { recursive: true, force: true })
  }
}

const mean = (xs: ReadonlyArray<number>) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0)
const pct = (x: number) => `${Math.round(100 * x)}%`.padStart(4)
const load = (dir: string) => lines(readFileSync(join(dir, "results.jsonl"), "utf8")) as Trial[]
/** A trial that never got to run says nothing about the agent: it is counted apart. */
const ran = (trials: ReadonlyArray<Trial>) => trials.filter((t) => !t.error)

const table = (trials: ReadonlyArray<Trial>) => {
  for (const id of [...new Set(trials.map((t) => t.case))].sort()) {
    const of = ran(trials.filter((t) => t.case === id))
    const failing = new Map<string, number>()
    for (const t of of) for (const [name, ok] of Object.entries(t.checks)) if (!ok) failing.set(name, (failing.get(name) ?? 0) + 1)
    console.log(`${id.padEnd(17)} pass ${String(of.filter((t) => t.pass).length).padStart(2)}/${of.length}  score ${pct(mean(of.map((t) => t.score)))}  sbx calls ${mean(of.map((t) => t.calls)).toFixed(1).padStart(4)}  ${[...failing].map(([n, k]) => `${n} ×${k}`).join("; ")}`)
  }
  const of = ran(trials)
  console.log(`\n${"all".padEnd(17)} pass ${of.filter((t) => t.pass).length}/${of.length} (${pct(mean(of.map((t) => Number(t.pass)))).trim()})  score ${pct(mean(of.map((t) => t.score))).trim()}  sbx calls ${mean(of.map((t) => t.calls)).toFixed(1)}  turns ${mean(of.map((t) => t.turns)).toFixed(1)}  list price $${of.reduce((a, t) => a + t.cost, 0).toFixed(2)}`)
  for (const t of trials.filter((t) => t.error)) console.log(`did not run: ${t.case} #${t.trial}: ${t.error}`)
}

const main = async () => {
  if (process.argv[2] === "compare") {
    const [a, b] = [load(process.argv[3]!), load(process.argv[4]!)].map(ran) as [Trial[], Trial[]]
    for (const id of [...new Set([...a, ...b].map((t) => t.case)), "all"]) {
      const cell = (ts: Trial[]) => { const of = id === "all" ? ts : ts.filter((t) => t.case === id); return `${String(of.filter((t) => t.pass).length).padStart(3)}/${String(of.length).padEnd(3)} ${pct(mean(of.map((t) => t.score)))} ${mean(of.map((t) => t.calls)).toFixed(1).padStart(5)} calls` }
      console.log(`${id.padEnd(17)} ${cell(a)}   →   ${cell(b)}`)
    }
    return 0
  }
  const { values: v, positionals } = parseArgs({ allowPositionals: true, strict: true, options: {
    sbx: { type: "string", default: resolve(HERE, "../../..") }, "claude-md": { type: "string", default: join(HERE, "prompts/CLAUDE.md") }, system: { type: "string", default: join(HERE, "prompts/system.md") },
    skill: { type: "string", default: "case" }, model: { type: "string", default: "claude-opus-5-5" }, trials: { type: "string", default: "1" }, jobs: { type: "string", default: "10" },
    "held-out": { type: "boolean" }, all: { type: "boolean" }, out: { type: "string" }, oracle: { type: "boolean", default: false }, keep: { type: "boolean", default: false },
  } })
  const unknown = positionals.filter((id) => !CASES.some((c) => c.id === id))
  if (unknown.length) throw new Error(`no case ${unknown.join(", ")}: there is ${CASES.map((c) => c.id).join(", ")}`)
  const cases = CASES.filter((c) => (positionals.length ? positionals.includes(c.id) : v.all || v.oracle || Boolean(c.heldOut) === Boolean(v["held-out"])))
  if (!v.oracle && !Bun.which("claude")) throw new Error("Claude Code (`claude`) is not on PATH: it does the tasks. `--oracle` needs none")
  const out = resolve(v.out ?? join(tmpdir(), `sbx-eval-${new Date().toISOString().replace(/[:.]/g, "")}`))
  mkdirSync(join(out, "transcripts"), { recursive: true })
  const variant: Variant = { sbx: resolve(v.sbx), entry: await bundle(resolve(v.sbx), join(realpathSync(out), "sbx")), claudeMd: resolve(v["claude-md"]), system: readFileSync(v.system, "utf8"), skill: v.skill as Variant["skill"] }
  writeFileSync(join(out, "variant.json"), JSON.stringify({ ...variant, model: v.model }, null, 1))
  keepWorlds = v.keep
  const todo = Array.from({ length: Number(v.trials) }, (_, i) => cases.map((c) => ({ c, trial: i + 1 }))).flat()
  const done: Trial[] = []
  await Promise.all(Array.from({ length: Math.min(Number(v.jobs), todo.length) }, async () => {
    for (let next = todo.shift(); next; next = todo.shift()) {
      const t = await attempt(next.c, next.trial, v.oracle ? "oracle" : v.model, variant, out, v.oracle)
      done.push(t)
      appendFileSync(join(out, "results.jsonl"), `${JSON.stringify(t)}\n`)
      console.error(`${t.error ? "ERROR" : t.pass ? "pass " : "FAIL "} ${t.case} #${t.trial} ${t.seconds}s ${t.error ?? Object.entries(t.checks).filter(([, ok]) => !ok).map(([n]) => n).join("; ")}`)
    }
  }))
  for (const made of worlds.values()) await made.then((world) => rmSync(world.dir, { recursive: true, force: true }), () => {})
  table(done)
  console.log(`\n${out}`)
  return v.oracle && done.some((t) => !t.pass) ? 1 : 0
}
/** Interrupted: the agents under way are stopped with it. */
for (const signal of ["SIGINT", "SIGTERM"] as const) process.on(signal, () => (stopAll(), process.exit(130)))
process.exit(await main())
