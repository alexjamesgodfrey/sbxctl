/**
 * Sample data for the live tier: what a run of real sandboxes (layer D) would send, made up from a
 * real plan run. The stacks, plugins and refusals are the plan's; the times, the checks inside the
 * sandboxes and two failures are invented, and the run says so (`sample: true`), as does the page.
 */
import type { CellResult, CheckResult, MatrixEvent } from "../events.ts"
import type { RunModel } from "./model.ts"

/** A small seeded random, so the same plan always gives the same sample. */
const random = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}

/** What is checked inside a sandbox for each plugin, by plugin id (an egress rule's id starts with egress-). */
const PLUGIN_CHECKS: Record<string, string> = {
  claude: "claude --version",
  codex: "codex --version",
  lazyvim: "nvim starts headless",
  sleep: "the idle watcher runs",
  opencode: "opencode --version",
  antigravity: "agy --version",
  t3: "T3 answers on its port",
  rex: "Rex answers on its port",
  tailscale: "joined the tailnet",
  models: "the model proxy answers",
  github: "gh auth status, token at the edge",
  aws: "aws sts get-caller-identity",
  docker: "docker run hello-world",
  mcp: "the MCP server lists its tools",
  "egress-allow": "pypi.org reached, example.com refused",
  cache: "the volume is mounted",
  image: "the image's layers are there",
  ssh: "ssh in as a person",
  coauthors: "a commit names who was connected",
  "codex-app": "the Codex app's config is written",
  browse: "a browser is lent",
  sessions: "a session is pushed",
  telemetry: "spans arrive",
  board: "the board answers",
  "t3-link": "T3 Code links to it",
  s3: "S3 Connect reaches the relay",
  "tailscale-ssh": "ssh build works",
  gateway: "a port is forwarded",
  start: "./run.sh exits 0",
}
const pluginCheck = (id: string) => PLUGIN_CHECKS[id] ?? (id.startsWith("egress-") ? "the header is added at the edge" : `${id} works`)

/** Seconds, by provider: [create, wake]. */
const SPEEDS: Record<string, readonly [readonly [number, number], readonly [number, number]]> = {
  docker: [[1.5, 3], [1.5, 4]],
  modal: [[2.5, 6], [2, 5]],
  nitro: [[5, 12], [3, 8]],
  exe: [[9, 22], [4, 9]],
}

/** The cells that fail in the sample, and how, so the page shows what a failure looks like. */
const FAILURES: Record<string, { readonly plugin: string; readonly detail: string }> = {
  "exe/more-agents": { plugin: "antigravity", detail: "agy --version: no answer in 30 s" },
  "nitro/company-net": { plugin: "start", detail: "./run.sh exited 1: build-server did not resolve" },
}

export const sampleEvents = (plan: RunModel, seed = 7): MatrixEvent[] => {
  const rand = random(seed)
  const between = (lo: number, hi: number) => lo + (hi - lo) * rand()
  const begin: MatrixEvent = {
    type: "begin",
    at: plan.info.at,
    tier: "live",
    title: "sbxctl / plugin matrix",
    providers: plan.info.providers,
    stacks: plan.info.stacks,
    cells: plan.info.cells,
    ids: plan.info.ids,
    ...({ sample: true } as object),
  }
  const timed: Array<{ t: number; event: MatrixEvent }> = []
  let last = 0
  for (const id of plan.info.ids) {
    const planned = plan.cells.get(id)?.result
    if (!planned) continue
    const provider = planned.provider
    const [create, wake] = SPEEDS[provider] ?? [[3, 8], [3, 8]]
    const t0 = Math.round(between(0, 2400))
    const checks: CheckResult[] = []
    let t = t0
    const step = (cid: string, label: string, seconds: number, ok = true, extra: Partial<CheckResult> = {}) => {
      t += Math.round(seconds * 1000)
      const check: CheckResult = { id: cid, label, ok, t, ...extra }
      checks.push(check)
      timed.push({ t, event: { type: "check", id, check } })
      return check
    }
    timed.push({ t: t0, event: { type: "cell-start", id, t: t0 } })

    let cell: CellResult
    if (planned.status === "refused") {
      step("outcome", "refused before anything was made", between(0.04, 0.12), true, { detail: planned.refusal?.message ?? "refused" })
      cell = { ...planned, t0, t1: t, checks: [...checks] }
    } else {
      const failure = FAILURES[id]
      const plugins = planned.plugins.map((p) => ({ ...p, state: "counts" as const }))
      step("created", "created", between(create[0], create[1]))
      step("booted", "booted and ready", between(12, 30) + plugins.length * between(1.5, 3.5))
      let failedAt: string | undefined
      for (const p of plugins) {
        const failing = failure?.plugin === p.factory || failure?.plugin === p.id
        step(`plugin:${p.id}`, pluginCheck(p.id), failing ? 30 : between(0.6, 5.5), !failing, { plugin: p.id, ...(failing ? { detail: failure!.detail } : {}) })
        if (failing) {
          failedAt = p.id
          break
        }
      }
      if (!failedAt) {
        step("slept", "slept, with a snapshot", between(3, 9))
        step("woke", "woke from it, work kept", between(wake[0], wake[1]))
      }
      step("removed", "removed", between(1, 3))
      const states = plugins.map((p) => {
        if (p.id === failedAt) return { ...p, state: "failed" as const, note: failure!.detail }
        const checked = checks.some((c) => c.plugin === p.id)
        return checked ? p : { ...p, state: "waiting" as const }
      })
      cell = { ...planned, status: failedAt ? "failed" : "planned", t0, t1: t, checks: [...checks], plugins: states }
    }
    timed.push({ t, event: { type: "cell", cell } })
    last = Math.max(last, t)
  }
  timed.sort((a, b) => a.t - b.t)
  const cells = timed.filter((x) => x.event.type === "cell").map((x) => (x.event as Extract<MatrixEvent, { type: "cell" }>).cell)
  const failed = cells.filter((c) => c.status === "failed").length
  const end: MatrixEvent = {
    type: "end",
    ms: last + 400,
    passed: cells.length - failed,
    failed,
    checks: cells.reduce((n, c) => n + c.checks.length, 0),
    coverage: [],
  }
  return [begin, ...timed.map((x) => x.event), end]
}
