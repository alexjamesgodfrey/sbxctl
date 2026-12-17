/**
 * Layer C of the plugin matrix: every planned cell's boot, run for real. Each cell gets a Linux
 * container of its own, on a network with no way out, made from the plan's base image and its
 * shared "base" layer; the files `up` would upload are put where they go, and the sandbox's own /run/sbx/boot.sh
 * runs as the instance's main process would. What a plugin's own image layer installs (claude,
 * tailscale, t3, sshd…) is a stand-in that notes it was run and does nothing.
 *
 * For each cell:
 * - every script parses: bash -n on every shell script (bash 5, as in a sandbox), py_compile on
 *   every Python one
 * - booted: boot.sh reaches "ready", not "failed: …", in time
 * - each plugin's boot steps ran (the runner's own timing lines say which)
 * - after ready: each post.d step exits 0
 * - slept: /run/sbx/stop.sh, what `sbx sleep` runs first, exits 0
 *
 * It needs Docker (on a Mac, Docker Desktop); the images are made once and kept.
 */
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import type { CellPlugin, CellResult, CheckResult, MatrixEvent, MatrixInfo, MatrixReport } from "./events.ts"
import { outlineOf, planCell, refusalOf } from "./matrix.ts"
import { factoryOf, PROVIDERS, STACKS, type MatrixProvider, type Stack } from "./stacks.ts"

/** Stand-ins: what plugins' layers install, and what talks to the world. Each notes it ran. */
export const BOOT_STUBS: ReadonlyArray<string> = [
  "claude", "codex", "opencode", "agy", "antigravity", "node", "npm", "npx", "uv", "uvx", "gh", "aws",
  "tailscale", "tailscaled", "t3", "rex", "nvim", "lazygit", "docker", "dockerd", "containerd",
  "sshd", "browse", "chromium", "s3", "systemctl", "service", "mount", "umount", "sudo",
]

/** The stand-in (boot-stub.sh): notes it ran; the daemons a boot waits on open their socket. */
const STUB = readFileSync(join(import.meta.dir, "boot-stub.sh"), "utf8")

/** For every bash: a command that isn't here is noted, as if it ran, and answers nothing. */
const STUB_ENV = `command_not_found_handle() { printf '%s\\n' "missing $*" >> /var/log/sbx-stubs.log; return 0; }
`

/** What runs in a cell's container (boot-driver.sh): puts the files in place, boots, says what happened. */
const DRIVER = readFileSync(join(import.meta.dir, "boot-driver.sh"), "utf8")

const docker = (args: ReadonlyArray<string>, input?: string) => {
  const done = Bun.spawnSync(["docker", ...args], { stdin: input ? Buffer.from(input) : "ignore", stdout: "pipe", stderr: "pipe" })
  return { code: done.exitCode ?? 1, out: done.stdout.toString(), err: done.stderr.toString() }
}

/**
 * Layers put in the boot image as the plan has them: the shared base, and the plugins' layers that
 * install only Debian packages or files of sbx's own (ssh's sshd, the aws name-service module).
 * The rest (claude, t3, tailscale… from the internet) are stand-ins.
 */
const REAL_LAYERS = ["base", "ssh", "aws-nss"]

/** The image a cell boots in: the plan's base image, REAL_LAYERS, and bun for the guest program. */
const bootImage = (base: string, layers: ReadonlyArray<string>, say: (line: string) => void): string => {
  if (docker(["version", "--format", "{{.Server.Version}}"]).code !== 0) throw new Error("the boot tier runs each cell in a container: start Docker (Docker Desktop on a Mac)")
  const dockerfile = [`FROM ${base}`, ...layers, `COPY --from=oven/bun:${Bun.version} /usr/local/bin/bun /usr/local/bin/bun`].join("\n")
  const tag = `sbx-matrix-boot:${createHash("sha256").update(dockerfile).digest("hex").slice(0, 12)}`
  if (docker(["image", "inspect", tag]).code === 0) return tag
  say(`making the boot image ${tag} from ${base} and the layers ${REAL_LAYERS.join(", ")} (once, a minute or two)`)
  const built = docker(["build", "-q", "-t", tag, "-"], dockerfile)
  if (built.code !== 0) throw new Error(`docker build failed:\n${built.err || built.out}`)
  return tag
}

/**
 * The network cells run on: Docker's internal kind, with nothing outside it reachable. Not "none":
 * with only a loopback interface glibc gives no IPv4 answers (AI_ADDRCONFIG), which a sandbox,
 * having an interface, never sees.
 */
const NETWORK = "sbx-matrix"
const ensureNetwork = () => {
  if (docker(["network", "inspect", NETWORK]).code === 0) return
  const made = docker(["network", "create", "--internal", NETWORK])
  if (made.code !== 0 && !made.err.includes("already exists")) throw new Error(`docker network create failed: ${made.err}`)
}

interface Booted {
  readonly state: string
  readonly steps: ReadonlyArray<{ readonly step: string; readonly ms: number }>
  readonly said: ReadonlyArray<string>
  readonly syntax: ReadonlyArray<string>
  readonly post: ReadonlyArray<{ readonly step: string; readonly code: number; readonly tail: string }>
  readonly stop?: { readonly code: number; readonly tail: string }
  readonly ran: ReadonlyArray<string>
  /** When each part ended, ms after the driver began (parsed, booted, post:<step>, stopped, end). */
  readonly clock: ReadonlyMap<string, number>
  readonly done: boolean
}

const parse = (text: string): Booted => {
  const lines = text.split("\n").filter((l) => l.startsWith("@@")).map((l) => l.slice(2))
  const of = (word: string) => lines.filter((l) => l.startsWith(`${word} `)).map((l) => l.slice(word.length + 1))
  const tail = (s: string) => s.replace(/^\S+ -?\d+ ?/, "")
  const stop = of("stop")[0]
  return {
    state: of("state")[0] ?? "none",
    steps: of("step").map((l) => {
      const m = /^(.+?): (\d+) ms$/.exec(l)
      return { step: m?.[1] ?? l, ms: Number(m?.[2] ?? 0) }
    }),
    said: of("said"),
    syntax: of("syntax"),
    post: of("post").map((l) => ({ step: l.split(" ")[0]!, code: Number(l.split(" ")[1]), tail: tail(l) })),
    ...(stop !== undefined ? { stop: { code: Number(stop.split(" ")[0]), tail: stop.replace(/^-?\d+ ?/, "") } } : {}),
    ran: of("ran"),
    clock: new Map(of("clock").map((l) => [l.split(" ")[0]!, Number(l.split(" ")[1])] as const)),
    done: lines.includes("done"),
  }
}

/** Which of a stack's plugins a boot step belongs to: the plugin whose id its name starts with. */
const ownerOf = (step: string, ids: ReadonlyArray<string>) =>
  [...ids].sort((a, b) => b.length - a.length).find((id) => step === id || step.startsWith(`${id}-`))

export interface BootOptions {
  readonly onEvent?: (event: MatrixEvent) => void
  readonly only?: ReadonlyArray<string>
  /** How many containers at once. */
  readonly concurrency?: number
  readonly say?: (line: string) => void
}

export const runBoot = async (options: BootOptions = {}): Promise<MatrixReport> => {
  const emit = options.onEvent ?? (() => {})
  const say = options.say ?? (() => {})
  const root = mkdtempSync(join(tmpdir(), "sbx-matrix-boot-"))
  const want = (provider: string, stack: string) => !options.only?.length || options.only.some((o) => o === `${provider}/${stack}` || o === provider || o === stack)
  const cells = PROVIDERS.flatMap((p) => STACKS.filter((s) => want(p.id, s.id)).map((s) => [p, s] as const))
  // The layers, as the plans of every cell have them.
  const layers = new Map<string, ReadonlyArray<string>>()
  let base = ""
  for (const [p, s] of cells) {
    const planned = await planCell(p, root, s.plugins(root, p.id))
    if (!planned.ok) continue
    base ||= planned.plan.image.base
    for (const step of planned.plan.image.steps) if (REAL_LAYERS.includes(step.id) && !layers.has(step.id)) layers.set(step.id, step.commands)
  }
  // Only refused cells: nothing to boot, and no image to make.
  const image = base ? bootImage(base, REAL_LAYERS.flatMap((id) => layers.get(id) ?? []), say) : ""
  if (base) ensureNetwork()

  const info: MatrixInfo = {
    tier: "boot",
    title: "sbxctl / plugin boot",
    providers: PROVIDERS.map((p) => ({ id: p.id, name: p.name, mark: p.mark, capabilities: [] })),
    stacks: STACKS.map((s) => {
      const byProvider = Object.fromEntries(PROVIDERS.map((p) => [p.id, s.plugins(root, p.id).map((x) => x.id)]))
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

  const one = async (provider: MatrixProvider, stack: Stack) => {
    const id = `${provider.id}/${stack.id}`
    const t0 = now()
    emit({ type: "cell-start", id, t: t0 })
    const checks: CheckResult[] = []
    const check = (cid: string, label: string, ok: boolean, detail?: string, plugin?: string, t?: number) => {
      const result: CheckResult = { id: cid, label, ok, ...(plugin ? { plugin } : {}), ...(detail ? { detail } : {}), t: t ?? now() }
      checks.push(result)
      emit({ type: "check", id, check: result })
      return ok
    }
    const dir = join(root, id.replace("/", "-"))
    mkdirSync(dir, { recursive: true })
    const cell = await bootCell(provider, stack, dir, image, check, now)
    const result: CellResult = { id, provider: provider.id, stack: stack.id, t0, t1: now(), checks, ...cell }
    results.push(result)
    emit({ type: "cell", cell: result })
  }

  try {
    const queue = [...cells]
    const workers = Array.from({ length: Math.max(1, options.concurrency ?? 6) }, async () => {
      for (let next = queue.shift(); next; next = queue.shift()) await one(next[0], next[1])
    })
    await Promise.all(workers)
  } finally {
    // SBX_MATRIX_KEEP=1 keeps each cell's files and driver, to run one by hand.
    if (process.env.SBX_MATRIX_KEEP) say(`kept the cells in ${root}`)
    else rmSync(root, { recursive: true, force: true })
  }
  const ms = now()
  const failed = results.filter((r) => r.status === "failed").length
  const checks = results.reduce((n, r) => n + r.checks.length, 0)
  emit({ type: "end", ms, passed: results.length - failed, failed, checks, coverage: [] })
  const ordered = info.ids.map((i) => results.find((r) => r.id === i)!).filter(Boolean)
  return { ...info, at, ms, passed: results.length - failed, failed, checks, uncovered: [], results: ordered }
}

const bootCell = async (
  provider: MatrixProvider,
  stack: Stack,
  dir: string,
  image: string,
  check: (id: string, label: string, ok: boolean, detail?: string, plugin?: string, t?: number) => boolean,
  now: () => number,
): Promise<Pick<CellResult, "status" | "plugins" | "plan" | "refusal">> => {
  const plugins = stack.plugins(dir, provider.id)
  const planned = await planCell(provider, dir, plugins)
  const expected = stack.refused?.[provider.id]
  if (!planned.ok || expected !== undefined) {
    const message = planned.ok ? "" : planned.message
    const refusal = planned.ok ? undefined : refusalOf(message)
    const ok = message === expected
    check("outcome", "refused before anything was made", ok, ok ? message : expected === undefined ? `refused: ${message}` : planned.ok ? `planned, but should be refused: ${expected}` : `refused, but with other words: ${message}`)
    return {
      status: ok ? "refused" : "failed",
      plugins: plugins.map((p) => ({ id: p.id, factory: factoryOf(p), state: refusal?.plugin === p.id ? "blocks" : "waiting" })),
      ...(refusal ? { refusal } : {}),
    }
  }
  // The cell's files, a manifest of where each goes, the stand-ins and the driver.
  const manifest: string[] = []
  for (const [path, file] of planned.bundle.files) {
    const at = join(dir, "files", path)
    mkdirSync(dirname(at), { recursive: true })
    writeFileSync(at, file.content)
    manifest.push(`${file.mode} ${path}`)
  }
  writeFileSync(join(dir, "manifest"), `${manifest.join("\n")}\n`)
  writeFileSync(join(dir, "stubs"), `${BOOT_STUBS.join("\n")}\n`)
  writeFileSync(join(dir, "stub.sh"), STUB)
  writeFileSync(join(dir, "stub-env.sh"), STUB_ENV)
  writeFileSync(join(dir, "driver.sh"), DRIVER)

  // Its sidecars (the aws plugin's edge) are reached by name: here, the container itself.
  const sidecars = planned.plan.spec.sidecars.flatMap((s) => ["--add-host", `${s.name}:127.0.0.1`])
  const proc = Bun.spawn(["docker", "run", "--rm", "--network", NETWORK, "--hostname", "cell", ...sidecars, "-v", `${dir}:/cell:ro`, image, "bash", "/cell/driver.sh"], { stdout: "pipe", stderr: "pipe" })
  const killer = setTimeout(() => proc.kill(), 240_000)
  const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()])
  await proc.exited
  clearTimeout(killer)
  const booted = parse(out)
  // A check's time: when its part ended in the container, by the driver's clock, the driver's end
  // being now (the container has just exited).
  const end = now()
  const at = (part: string) => {
    const ms = booted.clock.get(part), last = booted.clock.get("end")
    return ms === undefined || last === undefined ? undefined : Math.max(0, end - (last - ms))
  }
  let failed = false
  const fail = (ok: boolean) => {
    if (!ok) failed = true
    return ok
  }

  fail(check("parses", "every script parses", booted.syntax.length === 0, booted.syntax.length ? booted.syntax.join("; ") : `${manifest.filter((m) => /\.(sh|py)$/.test(m)).length} scripts`, undefined, at("parsed")))
  const ready = booted.state === "ready"
  fail(check("booted", "booted to ready", ready, ready ? `${booted.steps.length} steps in ${booted.steps.reduce((n, s) => n + s.ms, 0)} ms` : `${booted.state}${booted.done ? "" : ` (the container ended early: ${err.trim().split("\n").slice(-2).join(" ")})`}${booted.said.length ? `: ${booted.said.slice(-3).join(" / ")}` : ""}`, undefined, at("booted")))

  const ids = plugins.map((p) => p.id)
  const states: CellPlugin[] = []
  for (const plugin of plugins) {
    const mine = booted.steps.filter((s) => ownerOf(s.step, ids) === plugin.id)
    const after = booted.post.filter((s) => ownerOf(s.step.replace(/^\d+-/, ""), ids) === plugin.id)
    const broken = after.filter((s) => s.code !== 0)
    const ok = ready && broken.length === 0
    const what = [
      mine.length ? `booted ${mine.map((s) => `${s.step} ${s.ms} ms`).join(", ")}` : "",
      after.length ? `after ready ${after.map((s) => `${s.step}${s.code ? ` exited ${s.code}${s.tail ? `: ${s.tail}` : ""}` : ""}`).join(", ")}` : "",
    ].filter(Boolean)
    const lastPost = after.at(-1)
    check(`plugin:${plugin.id}`, mine.length || after.length ? "its steps ran" : "no steps of its own in the sandbox", ok, what.join("; ") || undefined, plugin.id, lastPost ? at(`post:${lastPost.step}`) : at("booted"))
    states.push({ id: plugin.id, factory: factoryOf(plugin), state: ok ? "counts" : ready ? "failed" : "waiting", ...(broken.length ? { note: broken.map((s) => `${s.step} exited ${s.code}`).join(", ") } : {}) })
    if (!ok) failed = true
  }
  if (ready) {
    const core = booted.post.filter((s) => !ownerOf(s.step.replace(/^\d+-/, ""), ids) && s.code !== 0)
    const lastPost = booted.post.at(-1)
    fail(check("after-ready", "after ready, every step exits 0", core.length === 0, core.length ? core.map((s) => `${s.step} exited ${s.code}${s.tail ? `: ${s.tail}` : ""}`).join("; ") : `${booted.post.length} steps`, undefined, lastPost ? at(`post:${lastPost.step}`) : at("booted")))
    fail(check("slept", "stop.sh exits 0", booted.stop?.code === 0, booted.stop ? (booted.stop.code === 0 ? undefined : `exited ${booted.stop.code}: ${booted.stop.tail}`) : "no stop.sh", undefined, at("stopped")))
  }
  return { status: failed ? "failed" : "planned", plugins: states, plan: outlineOf(planned.plan) }
}
