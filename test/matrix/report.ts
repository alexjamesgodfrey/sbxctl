#!/usr/bin/env bun
/**
 * A report of a matrix run, as one HTML file that opens anywhere: the film of the run, every cell
 * with how long it took and (live) about what it cost, a timeline of each cell's steps, and each
 * check with what it found.
 *
 *   bun test/matrix/report.ts --tier live --open          run the live tier, film it, write the report
 *   bun test/matrix/report.ts --tier plan --no-video      any tier; without the film it takes seconds
 *   bun test/matrix/report.ts --from live.jsonl --open    a run recorded with `run.ts --events`
 *
 * Options: --only (as run.ts), --out FILE (else a file in the temp directory, named on stderr),
 * --no-video, --open. The live tier takes its providers from the environment (live.ts). The run's
 * exit code is this command's.
 */
import { execSync, spawn } from "node:child_process"
import { createWriteStream, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { basename, dirname, isAbsolute, join, resolve } from "node:path"
import { parseArgs } from "node:util"
import type { CellResult, CheckResult, MatrixEvent, MatrixInfo } from "./events.ts"
import { assetBundle, markKeyOf } from "./marks.ts"
import type { AssetBundle } from "./view/bundle.ts"

const ROOT = resolve(import.meta.dir, "../..")

// ---------------------------------------------------------------- what a cell costs

export interface Resources {
  readonly cpu: number
  readonly memoryMiB: number
}

/**
 * About what a second of a sandbox costs on each provider, in USD, and where the price comes from
 * (looked up 2026-12-17). Only Modal charges by the second; the others cost the same whether the
 * matrix runs or not.
 */
export const PRICES: Readonly<Record<string, { readonly perSecond: (r: Resources) => number; readonly note: string }>> = {
  modal: {
    perSecond: (r) => r.cpu * 0.00003942 + (r.memoryMiB / 1024) * 0.00000667,
    note: "Modal sandboxes: $0.00003942 a physical core-second and $0.00000667 a GiB-second (modal.com/pricing, 2026-12-17). sbx asks Modal for its cpu as physical cores.",
  },
  docker: { perSecond: () => 0, note: "Local Docker: this machine." },
  exe: { perSecond: () => 0, note: "exe.dev: a flat monthly plan; its pricing page lists no charge for a VM." },
  nitro: { perSecond: () => 0, note: "AWS Nitro: pods on the EKS cluster that runs anyway (about $640 a month); a cell adds to it only if the cluster has to grow." },
}

/** When a cell doesn't say what it asked for: sbx's default size. */
const DEFAULT_RESOURCES: Resources = { cpu: 4, memoryMiB: 8192 }

/** About what a cell cost: every second from asking for it to its removal, at its provider's price. An upper bound. */
export const costOf = (cell: CellResult): number | undefined => {
  const price = PRICES[cell.provider]
  if (!price) return undefined
  return price.perSecond(cell.resources ?? DEFAULT_RESOURCES) * ((cell.t1 - cell.t0) / 1000)
}

// ---------------------------------------------------------------- the page

const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;")
const seconds = (ms: number) => (ms < 1000 ? `${Math.round(ms)} ms` : ms < 60_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60_000)} m ${Math.round((ms % 60_000) / 1000)} s`)
const dollars = (usd: number) => (usd === 0 ? "$0" : usd < 0.001 ? "<$0.001" : usd < 0.01 ? `$${usd.toFixed(3)}` : `$${usd.toFixed(2)}`)

/** A step's colour on the timeline: by what it is, red when it failed. */
const ACCENT: Record<string, string> = {
  claude: "#d97757", codex: "#d4d4d8", opencode: "#c4c4cc", antigravity: "#5b8def", t3: "#8b5cf6", rex: "#c084fc",
  tailscale: "#a1a1aa", models: "#e879f9", github: "#e4e4e7", aws: "#ff9900", docker: "#2496ed", lazyvim: "#57a143",
  sleep: "#93c5fd", mcp: "#d4d4d8", ssh: "#a3e635", browse: "#38bdf8", coauthors: "#f9a8d4", gateway: "#2dd4bf",
  start: "#4ade80", sessions: "#c4b5fd", telemetry: "#fb7185", webhooks: "#f97316", board: "#e4e4e7", s3: "#ff9900",
}
const STEP_COLOR: Record<string, string> = {
  outcome: "#52525b", init: "#a78bfa", created: "#3b82f6", given: "#60a5fa", wrote: "#2dd4bf", slept: "#818cf8",
  woke: "#38bdf8", kept: "#2dd4bf", secrets: "#facc15", removed: "#71717a", left: "#a1a1aa", home: "#a1a1aa",
  parses: "#71717a", booted: "#3b82f6", "after-ready": "#2dd4bf", stable: "#60a5fa", counts: "#818cf8",
  clashes: "#a78bfa", saved: "#71717a", stopped: "#ef4444",
}
const colorOf = (check: CheckResult) =>
  !check.ok ? "#ef4444" : check.plugin ? (ACCENT[check.plugin] ?? "#a1a1aa") : (STEP_COLOR[check.id] ?? "#a1a1aa")

const markImg = (bundle: AssetBundle, key: string, size: number) => {
  const info = bundle.marks[key]
  const file = info ? bundle.files[info.asset] : undefined
  if (!info || !file) return ""
  const src = file.startsWith("data:") ? file : `data:image/svg+xml;base64,${Buffer.from(file).toString("base64")}`
  return `<span class="mark${info.lightBackground ? " light" : ""}" style="width:${size}px;height:${size}px" title="${esc(info.name)}"><img src="${src}" alt="${esc(info.name)}" class="${info.mono ? "mono" : ""}"></span>`
}

const TIER_WORDS: Record<string, string> = {
  plan: "Planned with the real engine and plugins: nothing started, nothing reached.",
  life: "Made, slept, woken and removed by the real engine, plugins and providers, their clouds in memory.",
  boot: "Each cell's boot run in a Linux container of its own, with stand-ins for what plugins install.",
  live: "Made on the real providers through the real sbx, looked inside, slept, woken and removed.",
}

export interface ReportOptions {
  /** The film, an MP4. */
  readonly video?: Uint8Array
  /** How the run was made, as typed. */
  readonly command?: string
  readonly commit?: string
}

export const reportHtml = (events: ReadonlyArray<MatrixEvent>, options: ReportOptions = {}): string => {
  const begin = events.find((e): e is Extract<MatrixEvent, { type: "begin" }> => e.type === "begin")
  const end = events.find((e): e is Extract<MatrixEvent, { type: "end" }> => e.type === "end")
  if (!begin) throw new Error("a run starts with a begin event")
  const info: MatrixInfo & { at: string } = begin
  const cells = info.ids.map((id) => events.find((e): e is Extract<MatrixEvent, { type: "cell" }> => e.type === "cell" && e.cell.id === id)?.cell).filter((c): c is CellResult => c !== undefined)
  const ms = end?.ms ?? Math.max(0, ...cells.map((c) => c.t1))
  const bundle = assetBundle()
  const live = info.tier === "live"
  const passed = cells.filter((c) => c.status === "planned").length
  const refused = cells.filter((c) => c.status === "refused").length
  const failed = cells.filter((c) => c.status === "failed").length
  const checks = cells.reduce((n, c) => n + c.checks.length, 0)
  const cost = live ? cells.reduce((n, c) => n + (costOf(c) ?? 0), 0) : undefined
  const providerName = (id: string) => info.providers.find((p) => p.id === id)?.name ?? id
  const providerMark = (id: string) => info.providers.find((p) => p.id === id)?.mark ?? id
  const stackName = (id: string) => info.stacks.find((s) => s.id === id)?.name ?? id
  const statusPill = (c: CellResult) =>
    `<span class="pill ${c.status}">${c.status === "planned" ? (info.tier === "plan" ? "planned" : "passed") : c.status === "refused" ? "refused as expected" : "failed"}</span>`

  // The steps of a cell: from one check to the next, each named by the check that ends it.
  const stepsOf = (c: CellResult) => {
    let from = c.t0
    return [...c.checks]
      .sort((a, b) => a.t - b.t)
      .map((k) => {
        const step = { check: k, from: Math.max(c.t0, Math.min(from, k.t)), to: Math.max(from, k.t) }
        from = Math.max(from, k.t)
        return step
      })
  }

  // ---- the timeline: a row for each cell, on the run's own time
  const axis = Math.max(1, ms)
  const ticks = (() => {
    const step = [100, 250, 500, 1000, 2000, 5000, 10_000, 15_000, 30_000, 60_000, 120_000, 300_000].find((s) => axis / s <= 8) ?? 600_000
    return Array.from({ length: Math.floor(axis / step) + 1 }, (_, i) => i * step)
  })()
  const pct = (t: number) => `${((100 * t) / axis).toFixed(3)}%`
  const byProvider = info.providers.map((p) => ({ p, cells: cells.filter((c) => c.provider === p.id) })).filter((g) => g.cells.length)
  const timeline = byProvider
    .map(
      ({ p, cells: group }) => `
      <div class="tl-group">
        <div class="tl-provider">${markImg(bundle, p.mark, 18)}<span>${esc(p.name)}</span></div>
        ${group
          .map((c) => {
            const segs = stepsOf(c)
              .map(({ check, from, to }) => {
                const tip = `${check.label}${check.plugin ? ` (${check.plugin})` : ""} · ${seconds(to - from)} · at ${seconds(to - c.t0)}${check.detail ? ` · ${check.detail}` : ""}`
                return `<div class="seg${check.ok ? "" : " bad"}" style="left:${pct(from)};width:max(2px, ${pct(to - from)});background:${colorOf(check)}" data-tip="${esc(tip)}"></div>`
              })
              .join("")
            return `<a class="tl-row" href="#cell-${esc(c.id.replace("/", "-"))}">
              <div class="tl-label">${esc(stackName(c.stack))}</div>
              <div class="tl-track">${segs}<span class="tl-end" style="left:${pct(c.t1)}">${seconds(c.t1 - c.t0)}</span></div>
            </a>`
          })
          .join("")}
      </div>`,
    )
    .join("")
  const axisHtml = ticks.map((t) => `<span style="left:${pct(t)}">${seconds(t)}</span>`).join("")
  // What each colour is: a plugin's look inside by its mark's colour, the other steps by theirs.
  const legend = new Map<string, { color: string; label: string }>()
  for (const c of cells) {
    for (const k of c.checks) {
      const key = k.plugin ?? k.id
      if (!legend.has(key) && k.ok) legend.set(key, { color: colorOf(k), label: k.plugin ? (bundle.marks[markKeyOf(bundle, k.plugin)]?.name ?? k.plugin) : k.label })
    }
  }
  if (cells.some((c) => c.checks.some((k) => !k.ok))) legend.set("(failed)", { color: "#ef4444", label: "failed" })
  const legendHtml = [...legend.values()].map((l) => `<span><span class="dot" style="background:${l.color}"></span>${esc(l.label)}</span>`).join("")

  // ---- the cells, each with its checks
  const rows = cells
    .map((c) => {
      const plugins = c.plugins.map((p) => markImg(bundle, markKeyOf(bundle, p.id), 16)).join("")
      const k = c.checks.filter((x) => x.ok).length
      const cellCost = live ? costOf(c) : undefined
      const steps = stepsOf(c)
        .map(
          ({ check, from, to }) => `<tr class="${check.ok ? "" : "bad"}">
            <td class="num">${seconds(to - c.t0)}</td>
            <td class="num">${seconds(to - from)}</td>
            <td><span class="dot" style="background:${colorOf(check)}"></span>${check.plugin ? markImg(bundle, markKeyOf(bundle, check.plugin), 14) : ""}${esc(check.label)}</td>
            <td>${check.ok ? "✓" : "✗"}</td>
            <td class="detail">${check.detail ? esc(check.detail) : ""}</td>
          </tr>`,
        )
        .join("")
      const refusal = c.refusal ? `<p class="refusal">${esc(c.refusal.message)}</p>` : ""
      return `<details class="cell ${c.status}"${c.status === "failed" ? " open" : ""} id="cell-${esc(c.id.replace("/", "-"))}">
        <summary>
          <span class="who">${markImg(bundle, providerMark(c.provider), 18)}<b>${esc(stackName(c.stack))}</b><span class="dim">on ${esc(providerName(c.provider))}</span></span>
          <span class="plugins">${plugins}</span>
          ${statusPill(c)}
          <span class="num">${seconds(c.t1 - c.t0)}</span>
          <span class="num dim">${k}/${c.checks.length} checks</span>
          ${live ? `<span class="num">${cellCost === undefined ? "–" : dollars(cellCost)}</span>` : ""}
        </summary>
        ${refusal}
        <table class="steps"><thead><tr><th>at</th><th>took</th><th>check</th><th></th><th>what it found</th></tr></thead><tbody>${steps}</tbody></table>
      </details>`
    })
    .join("")

  const perProvider = byProvider
    .map(({ p, cells: group }) => {
      const pc = live ? group.reduce((n, c) => n + (costOf(c) ?? 0), 0) : undefined
      const bad = group.filter((c) => c.status === "failed").length
      return `<div class="kpi small">
        <div class="kpi-head">${markImg(bundle, p.mark, 18)}${esc(p.name)}</div>
        <div><b>${group.length - bad}</b>/${group.length} ${live || info.tier !== "plan" ? "passed" : "as expected"}</div>
        <div class="dim">${seconds(Math.max(...group.map((c) => c.t1 - c.t0)))} longest</div>
        ${pc !== undefined ? `<div class="dim">${dollars(pc)}</div>` : ""}
      </div>`
    })
    .join("")

  const notes = live
    ? `<ul>${info.providers.map((p) => `<li>${esc(PRICES[p.id]?.note ?? `${p.name}: no price known`)}</li>`).join("")}
        <li>A cell's cost counts every second from asking for its sandbox to its removal, at the size it asked for (${[...new Set(cells.map((c) => (c.resources ? `${c.resources.cpu} CPU, ${c.resources.memoryMiB / 1024} GiB` : "")).filter(Boolean))].join("; ") || "4 CPU, 8 GiB"}): an upper bound. Not counted: building a stack's image the first time (once, then kept), and its snapshot while asleep (seconds).</li></ul>`
    : ""
  const video = options.video
    ? `<section class="card film"><video controls autoplay muted loop playsinline src="data:video/mp4;base64,${Buffer.from(options.video).toString("base64")}"></video></section>`
    : ""
  const title = `sbxctl plugin matrix · ${info.tier}`
  const when = new Date(info.at)

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { --bg: #0b0b0c; --card: #141416; --line: rgba(255,255,255,0.07); --text: #ededed; --soft: #a1a1aa; --dim: #6b6b73; --ok: #22c55e; --bad: #ef4444; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 Inter, ui-sans-serif, system-ui, -apple-system, sans-serif; }
  main { max-width: 1240px; margin: 0 auto; padding: 32px 16px 64px; }
  h1 { font-size: 28px; font-weight: 650; margin: 0; letter-spacing: -0.01em; }
  h2 { font-size: 13px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--dim); margin: 0 0 12px; }
  .sub { color: var(--soft); margin: 4px 0 0; }
  .meta { color: var(--dim); font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; margin-top: 8px; word-break: break-all; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 18px; margin-top: 18px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-top: 22px; }
  .kpi { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 14px 16px; }
  .kpi .big { font: 600 28px ui-monospace, SFMono-Regular, Menlo, monospace; }
  .kpi .label { color: var(--dim); font-size: 12px; }
  .kpi.small { font-size: 13px; }
  .kpi-head { display: flex; align-items: center; gap: 8px; font-weight: 600; margin-bottom: 4px; }
  .dim { color: var(--dim); }
  .film video { width: 100%; border-radius: 10px; display: block; background: #000; }
  .film { padding: 10px; }
  .mark { display: inline-flex; align-items: center; justify-content: center; border-radius: 5px; background: #222226; padding: 2px; margin-right: 6px; vertical-align: middle; flex: none; }
  .mark.light { background: #e4e4e7; }
  .mark img { width: 100%; height: 100%; object-fit: contain; }
  .mark img.mono { filter: invert(1) brightness(0.92); }
  .legend { display: flex; flex-wrap: wrap; gap: 6px 16px; color: var(--soft); font-size: 12px; margin-bottom: 14px; }
  .tl-axis { position: relative; height: 18px; margin: 0 72px 0 150px; color: var(--dim); font: 11px ui-monospace, Menlo, monospace; }
  .tl-axis span { position: absolute; transform: translateX(-50%); white-space: nowrap; }
  .tl-group { margin-top: 10px; }
  .tl-provider { display: flex; align-items: center; color: var(--soft); font-weight: 600; font-size: 13px; margin: 6px 0; }
  .tl-row { display: flex; align-items: center; height: 26px; text-decoration: none; color: inherit; border-radius: 6px; }
  .tl-row:hover { background: rgba(255,255,255,0.03); }
  .tl-label { width: 150px; flex: none; color: var(--soft); font-size: 13px; padding-left: 26px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tl-track { position: relative; flex: 1; height: 14px; margin-right: 72px; background: rgba(255,255,255,0.03); border-radius: 4px; }
  .seg { position: absolute; top: 0; height: 100%; border-radius: 3px; opacity: 0.9; box-shadow: inset -1px 0 0 rgba(0,0,0,0.5); }
  .seg:hover { opacity: 1; outline: 1px solid #fff; z-index: 2; }
  .seg.bad { background-image: repeating-linear-gradient(45deg, rgba(0,0,0,0.25) 0 4px, transparent 4px 8px); }
  .tl-end { position: absolute; top: -1px; margin-left: 6px; color: var(--dim); font: 11px ui-monospace, Menlo, monospace; white-space: nowrap; }
  #tip { position: fixed; pointer-events: none; background: #1f1f23; border: 1px solid rgba(255,255,255,0.12); border-radius: 8px; padding: 8px 10px; font-size: 12px; max-width: 460px; display: none; z-index: 10; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
  details.cell { border-top: 1px solid var(--line); }
  details.cell:first-of-type { border-top: 0; }
  summary { display: grid; grid-template-columns: minmax(220px, 2fr) minmax(120px, 2fr) 150px 80px 110px ${live ? "80px" : ""}; align-items: center; gap: 10px; padding: 10px 4px; cursor: pointer; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  summary:hover { background: rgba(255,255,255,0.02); }
  .who { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .who b { font-weight: 600; }
  .plugins { display: flex; flex-wrap: wrap; gap: 2px; }
  .plugins .mark { margin-right: 0; }
  .num { font: 12.5px ui-monospace, SFMono-Regular, Menlo, monospace; text-align: right; }
  .pill { justify-self: start; font-size: 12px; padding: 2px 9px; border-radius: 999px; border: 1px solid var(--line); }
  .pill.planned { color: #86efac; background: rgba(34,197,94,0.1); border-color: rgba(34,197,94,0.25); }
  .pill.refused { color: var(--soft); background: rgba(255,255,255,0.04); }
  .pill.failed { color: #fca5a5; background: rgba(239,68,68,0.12); border-color: rgba(239,68,68,0.3); }
  .refusal { color: var(--soft); margin: 0 4px 10px; font-size: 13px; }
  table.steps { width: 100%; border-collapse: collapse; margin: 0 0 14px; font-size: 13px; }
  table.steps th { text-align: left; color: var(--dim); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; padding: 4px 8px; }
  table.steps td { padding: 5px 8px; border-top: 1px solid var(--line); vertical-align: top; }
  table.steps td.num { width: 80px; }
  table.steps tr.bad td { color: #fca5a5; }
  td.detail { color: var(--soft); font: 12px ui-monospace, Menlo, monospace; word-break: break-word; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 2px; margin-right: 8px; vertical-align: middle; }
  .notes ul { margin: 0; padding-left: 18px; color: var(--soft); }
  .notes li { margin: 4px 0; }
  code { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; background: rgba(255,255,255,0.05); padding: 2px 6px; border-radius: 5px; }
  @media (max-width: 760px) {
    summary { grid-template-columns: 1fr auto; }
    summary .plugins, summary .dim.num { display: none; }
    .tl-label { width: 96px; padding-left: 4px; }
    .tl-axis { margin-left: 96px; margin-right: 56px; }
    .tl-track { margin-right: 56px; }
  }
</style>
</head>
<body>
<main>
  <h1>${esc(title)}</h1>
  <p class="sub">${esc(TIER_WORDS[info.tier] ?? "")}</p>
  <div class="meta">${esc(when.toISOString().replace("T", " ").slice(0, 19))} UTC${options.commit ? ` · ${esc(options.commit)}` : ""}${options.command ? ` · ${esc(options.command)}` : ""}</div>

  <div class="kpis">
    <div class="kpi"><div class="big">${cells.length}</div><div class="label">${info.tier === "plan" ? "cells" : "sandboxes"} · ${info.stacks.length} stacks × ${info.providers.length} providers</div></div>
    <div class="kpi"><div class="big" style="color:${failed ? "var(--bad)" : "var(--ok)"}">${passed}</div><div class="label">${info.tier === "plan" ? "planned" : "passed"}${refused ? ` · ${refused} refused as expected` : ""}${failed ? ` · <span style="color:var(--bad)">${failed} failed</span>` : ""}</div></div>
    <div class="kpi"><div class="big">${seconds(ms)}</div><div class="label">from start to end · ${checks} checks</div></div>
    ${cost !== undefined ? `<div class="kpi"><div class="big">${dollars(cost)}</div><div class="label">about what it cost (see below)</div></div>` : ""}
  </div>
  <div class="kpis">${perProvider}</div>

  ${video}

  <section class="card">
    <h2>Timeline</h2>
    <div class="legend">${legendHtml}</div>
    <div class="tl-axis">${axisHtml}</div>
    ${timeline}
  </section>

  <section class="card">
    <h2>Cells</h2>
    ${rows}
  </section>

  ${notes ? `<section class="card notes"><h2>What the cost counts</h2>${notes}</section>` : ""}
  <section class="card notes"><h2>Run it again</h2><ul>
    <li><code>${esc(options.command ?? `bun test/matrix/report.ts --tier ${info.tier} --open`)}</code></li>
    <li>The run's events are in this page (<code>#events</code>): <code>bun test/matrix/report.ts --from FILE</code> remakes a report from them.</li>
  </ul></section>
</main>
<div id="tip"></div>
<script type="application/json" id="events">${JSON.stringify(events).replaceAll("</", "<\\/")}</script>
<script>
  const tip = document.getElementById("tip");
  document.addEventListener("mousemove", (e) => {
    const seg = e.target.closest && e.target.closest(".seg");
    if (!seg) { tip.style.display = "none"; return; }
    tip.textContent = seg.dataset.tip;
    tip.style.display = "block";
    const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
    tip.style.left = x + "px";
    tip.style.top = (e.clientY + 16) + "px";
  });
  // A timeline row opens its cell.
  document.querySelectorAll(".tl-row").forEach((a) => a.addEventListener("click", () => {
    const d = document.querySelector(a.getAttribute("href"));
    if (d) d.open = true;
  }));
</script>
</body>
</html>
`
}

// ---------------------------------------------------------------- the command

if (import.meta.main) {
  const { values } = parseArgs({
    args: Bun.argv.slice(2),
    strict: true,
    options: {
      tier: { type: "string" },
      only: { type: "string" },
      from: { type: "string" },
      out: { type: "string" },
      "no-video": { type: "boolean" },
      open: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  })
  if (values.help) {
    console.error(readFileSync(import.meta.path, "utf8").split("\n").slice(2, 15).map((l) => l.replace(/^ \* ?/, "")).join("\n"))
    process.exit(0)
  }
  const say = (line: string) => console.error(`matrix: ${line}`)
  if (values.from && (values.tier || values.only)) {
    say("--from makes a report of a recorded run: --tier and --only go with a new run")
    process.exit(2)
  }
  const at = (p: string) => (isAbsolute(p) ? p : resolve(process.cwd(), p))
  const tier = values.tier ?? "plan"
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)
  const out = at(values.out ?? join(mkdtempSync(join(tmpdir(), "sbx-matrix-report-")), `matrix-${values.from ? "run" : tier}-${stamp}.html`))
  const dir = dirname(out)
  const base = basename(out).replace(/\.html?$/, "")

  // The run: recorded, or made now with its events kept next to the report.
  let exit = 0
  const eventsFile = values.from ? at(values.from) : join(dir, `${base}.jsonl`)
  const args = ["test/matrix/run.ts", "--tier", tier, "--events", ...(values.only ? ["--only", values.only] : [])]
  if (!values.from) {
    say(`running: bun ${args.join(" ")}`)
    exit = await new Promise<number>((done) => {
      const child = spawn("bun", args, { cwd: ROOT, stdio: ["ignore", "pipe", "inherit"] })
      // Each event on disk as it comes: a run stopped half way (a CI timeout) keeps what it did.
      const sink = createWriteStream(eventsFile)
      child.stdout.pipe(sink)
      // Ctrl-C reaches the run too, which stops cleanly (live.ts); the report is made of what it did.
      process.on("SIGINT", () => {})
      let code: number | null = null
      const closed = new Promise<void>((r) => child.on("close", (c) => ((code = c), r())))
      const written = new Promise<void>((r) => sink.on("finish", () => r()))
      void Promise.all([closed, written]).then(() => done(code ?? 1))
    })
  }
  if (!existsSync(eventsFile)) {
    say(`no events in ${eventsFile}`)
    process.exit(1)
  }
  const events = readFileSync(eventsFile, "utf8").split("\n").filter((l) => l.trim().startsWith("{")).map((l) => JSON.parse(l) as MatrixEvent)
  if (!events.some((e) => e.type === "begin")) {
    say("the run sent no events: see above")
    process.exit(exit || 1)
  }

  // The film, unless asked not to: from the recorded events, by view.ts.
  let video: Uint8Array | undefined
  if (!values["no-video"]) {
    const mp4 = join(dir, `${base}.mp4`)
    say("filming the run…")
    const film = Bun.spawnSync(["bun", "test/matrix/view.ts", "--from", eventsFile, "--export", mp4], { cwd: ROOT, stdout: "inherit", stderr: "inherit" })
    if (film.exitCode === 0 && existsSync(mp4)) video = readFileSync(mp4)
    else say("no film (it needs Chrome and ffmpeg): the report goes on without it")
  }

  let commit: string | undefined
  try {
    commit = execSync("git rev-parse --short HEAD", { cwd: ROOT, encoding: "utf8" }).trim()
  } catch {
    // Not a checkout.
  }
  const command = values.from ? `bun test/matrix/report.ts --from ${values.from}` : `bun test/matrix/report.ts --tier ${tier}${values.only ? ` --only ${values.only}` : ""}`
  writeFileSync(out, reportHtml(events, { ...(video ? { video } : {}), command, ...(commit ? { commit } : {}) }))
  say(`wrote ${out}`)
  if (values.open) Bun.spawn([process.platform === "darwin" ? "open" : "xdg-open", out], { stdout: "ignore", stderr: "ignore" })
  process.exit(exit)
}
