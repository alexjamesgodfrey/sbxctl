/**
 * The stage: one 1920×1080 frame of a run, drawn on a canvas from the run and a moment of its film
 * (timeline.ts). The page draws it scaled to the window; the export draws it frame by frame.
 *
 * The grid is a block per provider (its tile first, then a tile per stack, the same stack in the
 * same place in every block). A tile shows its stack's plugins as their marks, lit as they are
 * checked; a refused one shows the provider's refusal as a small sheet.
 */
import type { CellPlugin, CheckResult } from "../events.ts"
import type { Assets } from "./assets.ts"
import { isLive, statusWord, type CellTrack, type RunModel } from "./model.ts"
import { easeInOut, easeOut, filmTime, type Scene, type Timeline } from "./timeline.ts"

export const W = 1920
export const H = 1080

export const SANS = `"Inter Matrix", Inter, system-ui, sans-serif`
export const MONO = `"Matrix Mono", "SF Mono", Menlo, monospace`
const sans = (px: number, weight = 400) => `${weight} ${px}px ${SANS}`
const mono = (px: number, weight = 400) => `${weight} ${px}px ${MONO}`

const C = {
  bg: "#0b0b0c",
  tile: "#131315",
  tileEdge: "rgba(255,255,255,0.045)",
  surface: "#18181b",
  chip: "#26262b",
  text: "#f4f4f5",
  soft: "#a1a1aa",
  dim: "#71717a",
  faint: "#3f3f46",
  ok: "#4ade80",
  warn: "#fbbf24",
  bad: "#f87171",
}

/** Every capability a provider can have (core/plugin.ts), in the order the fingerprint shows them. */
const CAPABILITIES = ["snapshots", "images", "volumes", "secrets", "sidecars", "sidecars.identity", "egress.headerInjection", "egress.allowlist", "connectTokens", "tunnels", "runtime.vm"]
const CAPABILITY_WORDS: Record<string, string> = {
  "egress.headerInjection": "edge headers",
  "egress.allowlist": "an allowlist",
  connectTokens: "connect tokens",
  "sidecars.identity": "sidecar identity",
  "runtime.vm": "a VM",
  ssh: "ssh",
  lends: "lent ports",
  forwards: "a tailnet",
}

/** What a profile, not a provider, lacks: another plugin or a network that offers it. */
const PROFILE_NEEDS = new Set(["ssh", "lends", "forwards", "T3"])

/** A color for each mark, for its layer of the image and its glow. */
const ACCENT: Record<string, string> = {
  claude: "#d97757", codex: "#d4d4d8", opencode: "#c4c4cc", antigravity: "#5b8def", t3: "#8b5cf6", rex: "#c084fc",
  tailscale: "#a1a1aa", models: "#e879f9", github: "#e4e4e7", aws: "#ff9900", docker: "#2496ed", lazyvim: "#57a143",
  sleep: "#93c5fd", mcp: "#d4d4d8", cache: "#fbbf24", image: "#f472b6", ssh: "#a3e635", browse: "#38bdf8",
  coauthors: "#f9a8d4", gateway: "#2dd4bf", start: "#4ade80", sessions: "#c4b5fd", telemetry: "#fb7185",
  board: "#e4e4e7", s3: "#ff9900", egress: "#fde68a", "egress-allow": "#fde68a", "t3-link": "#a78bfa", "tailscale-ssh": "#a1a1aa",
  modal: "#62de61", nitro: "#ff9900", exe: "#e5e7eb",
}
const PLATFORM_LAYERS: Record<string, string> = { base: "#3b3b42", node: "#4a4a52", "cli-tools": "#585861", "sbx-nfs": "#3b3b42" }

export interface Rect {
  readonly x: number
  readonly y: number
  readonly w: number
  readonly h: number
}

export interface Layout {
  readonly tiles: ReadonlyMap<string, Rect>
  readonly providers: ReadonlyMap<string, Rect>
}

/**
 * Each provider is a block: its name in a narrow column down the left, its stacks four to a row
 * beside it. Two blocks to a row when there are up to four providers.
 */
export const layoutOf = (model: RunModel): Layout => {
  const providers = model.info.providers
  const stacks = model.info.stacks
  const cols = 4
  const rowsPerBlock = Math.max(1, Math.ceil(stacks.length / cols))
  const perRow = providers.length <= 1 ? 1 : providers.length <= 4 ? 2 : 3
  const blockRows = Math.ceil(providers.length / perRow)
  const area = { x: 64, y: 158, w: W - 128, h: H - 158 - 46 }
  const gap = 14
  const gx = 46
  const gy = 34
  /** The provider's column, as a part of a tile's width. */
  const pw = 0.62
  let tw = (area.w - perRow * cols * gap - (perRow - 1) * gx) / (perRow * (cols + pw))
  let th = (area.h - blockRows * (rowsPerBlock - 1) * gap - (blockRows - 1) * gy) / (blockRows * rowsPerBlock)
  tw = Math.min(tw, th * 1.75)
  th = Math.min(th, tw / 1.3)
  const blockW = pw * tw + cols * (tw + gap)
  const blockH = rowsPerBlock * th + (rowsPerBlock - 1) * gap
  const gridW = perRow * blockW + (perRow - 1) * gx
  const gridH = blockRows * blockH + (blockRows - 1) * gy
  const x0 = area.x + (area.w - gridW) / 2
  const y0 = area.y + (area.h - gridH) / 2
  const tiles = new Map<string, Rect>()
  const provs = new Map<string, Rect>()
  providers.forEach((p, pi) => {
    const bx = x0 + (pi % perRow) * (blockW + gx)
    const by = y0 + Math.floor(pi / perRow) * (blockH + gy)
    provs.set(p.id, { x: bx, y: by, w: pw * tw, h: blockH })
    stacks.forEach((s, si) =>
      tiles.set(`${p.id}/${s.id}`, { x: bx + pw * tw + gap + (si % cols) * (tw + gap), y: by + Math.floor(si / cols) * (th + gap), w: tw, h: th }),
    )
  })
  return { tiles, providers: provs }
}

/** Where a point of the stage is: a cell, a provider, or nothing. */
export const hitTest = (layout: Layout, x: number, y: number): { kind: "cell" | "provider"; id: string } | undefined => {
  const inside = (r: Rect) => x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h
  for (const [id, r] of layout.tiles) if (inside(r)) return { kind: "cell", id }
  for (const [id, r] of layout.providers) if (inside(r)) return { kind: "provider", id }
  return undefined
}

export interface Draw {
  readonly ctx: CanvasRenderingContext2D
  readonly model: RunModel
  readonly assets: Assets
  readonly layout: Layout
  /** Maps run time to film time, for what animates from the moment it happened. */
  readonly tl: Pick<Timeline, "intro" | "speed">
  /** Device pixels per stage pixel, for drawing marks sharp. */
  readonly scale: number
  readonly hover?: string
  /** Below the title: "real time, not sped up", "sped up 74×". */
  readonly speedLabel: string
}

// ---------------------------------------------------------------- drawing helpers

const clamp = (x: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, x))
const lerp = (a: number, b: number, k: number) => a + (b - a) * k
const easeBack = (x: number) => {
  const c = 1.5
  return 1 + (c + 1) * (x - 1) ** 3 + c * (x - 1) ** 2
}

const round = (ctx: CanvasRenderingContext2D, r: Rect, radius: number) => {
  ctx.beginPath()
  ctx.roundRect(r.x, r.y, r.w, r.h, radius)
}

const write = (ctx: CanvasRenderingContext2D, s: string, x: number, y: number, font: string, color: string, align: CanvasTextAlign = "left") => {
  ctx.font = font
  ctx.fillStyle = color
  ctx.textAlign = align
  ctx.textBaseline = "alphabetic"
  ctx.fillText(s, x, y)
}

const fit = (ctx: CanvasRenderingContext2D, s: string, max: number, font: string) => {
  ctx.font = font
  if (ctx.measureText(s).width <= max) return s
  let cut = s
  while (cut.length > 1 && ctx.measureText(cut + "…").width > max) cut = cut.slice(0, -1)
  return cut + "…"
}

const wrap = (ctx: CanvasRenderingContext2D, s: string, max: number, font: string, lines = 3): string[] => {
  ctx.font = font
  const out: string[] = []
  let line = ""
  for (const word of s.split(/\s+/)) {
    const next = line ? `${line} ${word}` : word
    if (ctx.measureText(next).width > max && line) {
      out.push(line)
      line = word
    } else line = next
  }
  if (line) out.push(line)
  if (out.length > lines) {
    const kept = out.slice(0, lines)
    kept[lines - 1] = fit(ctx, `${kept[lines - 1]} ${out.slice(lines).join(" ")}`, max, font)
    return kept
  }
  return out
}

const markName = (d: Draw, pluginId: string) => {
  if (pluginId.startsWith("egress-") && pluginId !== "egress-allow") return `Egress: ${pluginId.slice(7)}`
  if (pluginId === "egress-allow") return "Egress allowlist"
  return d.assets.mark(d.assets.keyOf(pluginId))?.name ?? pluginId
}

/** A plugin's or provider's mark on a rounded square. */
const chip = (d: Draw, key: string, cx: number, cy: number, size: number, opts: { alpha?: number; ring?: string; pop?: number; ghost?: boolean } = {}) => {
  const { ctx, assets } = d
  const pop = opts.pop ?? 1
  if (pop <= 0) return
  const s = size * (pop >= 1 ? 1 : 0.55 + 0.45 * easeBack(clamp(pop)))
  ctx.save()
  ctx.globalAlpha *= (opts.alpha ?? 1) * clamp(pop * 2)
  const r = { x: cx - s / 2, y: cy - s / 2, w: s, h: s }
  const radius = s * 0.26
  if (opts.ghost) {
    round(ctx, r, radius)
    ctx.setLineDash([3, 3])
    ctx.strokeStyle = "rgba(255,255,255,0.16)"
    ctx.lineWidth = 1
    ctx.stroke()
    ctx.setLineDash([])
    ctx.restore()
    return
  }
  const info = assets.mark(key)
  if (assets.fullBleed(key)) {
    ctx.save()
    round(ctx, r, radius)
    ctx.clip()
    const img = assets.image(key, s * d.scale)
    if (img) ctx.drawImage(img, r.x, r.y, s, s)
    ctx.restore()
    round(ctx, r, radius)
    ctx.strokeStyle = "rgba(255,255,255,0.10)"
    ctx.lineWidth = 1
    ctx.stroke()
  } else {
    round(ctx, r, radius)
    ctx.fillStyle = info?.lightBackground ? "#f4f4f5" : C.chip
    ctx.fill()
    ctx.strokeStyle = "rgba(255,255,255,0.07)"
    ctx.lineWidth = 1
    ctx.stroke()
    const inner = s * 0.6
    const img = assets.image(key, inner * d.scale)
    if (img) ctx.drawImage(img, cx - inner / 2, cy - inner / 2, inner, inner)
  }
  if (opts.ring) {
    round(ctx, { x: r.x - 3.5, y: r.y - 3.5, w: r.w + 7, h: r.h + 7 }, radius + 3.5)
    ctx.strokeStyle = opts.ring
    ctx.lineWidth = 2
    ctx.stroke()
  }
  ctx.restore()
}

/** ✓, ⊘ or ✗ in a small circle. */
const glyph = (ctx: CanvasRenderingContext2D, kind: "ok" | "refused" | "bad" | "pending", cx: number, cy: number, r: number, alpha = 1) => {
  ctx.save()
  ctx.globalAlpha *= alpha
  const color = kind === "ok" ? C.ok : kind === "bad" ? C.bad : C.soft
  ctx.beginPath()
  ctx.arc(cx, cy, r, 0, Math.PI * 2)
  if (kind === "pending") {
    ctx.strokeStyle = "rgba(255,255,255,0.18)"
    ctx.lineWidth = 1.5
    ctx.stroke()
    ctx.restore()
    return
  }
  ctx.fillStyle = kind === "ok" ? "rgba(74,222,128,0.16)" : kind === "bad" ? "rgba(248,113,113,0.18)" : "rgba(161,161,170,0.14)"
  ctx.fill()
  ctx.strokeStyle = color
  ctx.lineWidth = Math.max(1.5, r * 0.22)
  ctx.lineCap = "round"
  ctx.lineJoin = "round"
  ctx.beginPath()
  const k = r * 0.45
  if (kind === "ok") {
    ctx.moveTo(cx - k, cy + 0.05 * r)
    ctx.lineTo(cx - 0.15 * r, cy + k * 0.85)
    ctx.lineTo(cx + k, cy - k * 0.8)
  } else if (kind === "bad") {
    ctx.moveTo(cx - k * 0.8, cy - k * 0.8)
    ctx.lineTo(cx + k * 0.8, cy + k * 0.8)
    ctx.moveTo(cx + k * 0.8, cy - k * 0.8)
    ctx.lineTo(cx - k * 0.8, cy + k * 0.8)
  } else {
    ctx.arc(cx, cy, k, 0, Math.PI * 2)
    ctx.moveTo(cx - k * 0.7, cy + k * 0.7)
    ctx.lineTo(cx + k * 0.7, cy - k * 0.7)
  }
  ctx.stroke()
  ctx.restore()
}

const layerColor = (d: Draw, id: string) => PLATFORM_LAYERS[id] ?? ACCENT[d.assets.keyOf(id === "aws-nss" ? "aws" : id)] ?? "#71717a"

export const formatMs = (ms: number, live: boolean): string => {
  if (!live) return `${(ms / 1000).toFixed(2)} s`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  const m = Math.floor(ms / 60_000)
  const s = Math.floor((ms % 60_000) / 1000)
  return `${m} m ${String(s).padStart(2, "0")} s`
}

const providerOf = (d: Draw, id: string) => d.model.info.providers.find((p) => p.id === id)
const stackOf = (d: Draw, id: string) => d.model.info.stacks.find((s) => s.id === id)
/** A cell's plugin ids before it has a result: its stack's, on its provider. */
const pluginsOf = (d: Draw, cell: { readonly stack: string; readonly provider: string }): ReadonlyArray<string> => {
  const stack = stackOf(d, cell.stack)
  return stack?.byProvider?.[cell.provider] ?? stack?.plugins ?? []
}

/** Where a plugin's light comes on, in film seconds, or undefined while it is dark. */
const lightTime = (d: Draw, cell: CellTrack, pluginId: string, index: number, rt: number): { at: number; failed: boolean } | undefined => {
  if (isLive(d.model) && cell.result?.status !== "refused") {
    const check = cell.checks.find((c) => c.plugin === pluginId && c.t <= rt)
    return check ? { at: filmTime(d.tl, check.t), failed: !check.ok } : undefined
  }
  if (cell.t1 === undefined || rt < cell.t1 || !cell.result) return undefined
  return { at: filmTime(d.tl, cell.t1) + index * 0.028, failed: false }
}

// ---------------------------------------------------------------- the grid

const drawProviderTile = (d: Draw, providerId: string, r: Rect) => {
  const { ctx } = d
  const p = providerOf(d, providerId)
  if (!p) return
  const cx = r.x + r.w / 2
  const size = Math.min(54, r.w * 0.5)
  const top = r.y + r.h / 2 - 34
  chip(d, p.mark, cx, top, size)
  write(ctx, fit(ctx, p.name, r.w, sans(17, 600)), cx, top + size / 2 + 28, sans(17, 600), C.text, "center")
  // The capabilities it has, lit, out of every one there is: two rows, to fit the column.
  const dot = 6
  const gap = 6
  const half = Math.ceil(CAPABILITIES.length / 2)
  const width = half * dot + (half - 1) * gap
  let x = cx - width / 2
  let y = top + size / 2 + 50
  CAPABILITIES.forEach((cap, i) => {
    if (i === half) {
      x = cx - width / 2
      y += dot + gap
    }
    ctx.beginPath()
    ctx.roundRect(x, y - dot / 2, dot, dot, 2)
    ctx.fillStyle = p.capabilities.includes(cap) ? "rgba(244,244,245,0.75)" : "rgba(255,255,255,0.09)"
    ctx.fill()
    x += dot + gap
  })
}

const drawTile = (d: Draw, scene: Scene, cell: CellTrack, r: Rect) => {
  const { ctx } = d
  const rt = scene.rt
  const hovered = d.hover === cell.id
  const started = cell.t0 !== undefined && rt >= cell.t0
  if (!started) {
    round(ctx, r, 11)
    ctx.fillStyle = C.tile
    ctx.fill()
    ctx.strokeStyle = hovered ? "rgba(255,255,255,0.14)" : C.tileEdge
    ctx.lineWidth = 1
    ctx.stroke()
    return
  }
  const result = cell.result
  const done = result !== undefined && cell.t1 !== undefined && rt >= cell.t1
  const since = done ? scene.t - filmTime(d.tl, cell.t1!) : 0
  const settle = done ? easeOut(clamp(since / 0.24)) : 0
  const status = done ? result.status : "running"
  const stack = stackOf(d, cell.stack)
  const pluginIds = result?.plugins.map((p) => p.id) ?? pluginsOf(d, cell)

  // The tile.
  round(ctx, r, 11)
  ctx.fillStyle = status === "failed" ? "#1c1314" : status === "refused" ? "#151517" : status === "running" ? "#161619" : C.surface
  ctx.fill()
  if (done && settle < 1) {
    ctx.fillStyle = `rgba(255,255,255,${0.09 * (1 - settle)})`
    ctx.fill()
  }
  ctx.strokeStyle =
    status === "failed" ? "rgba(248,113,113,0.75)" : hovered ? "rgba(255,255,255,0.28)" : status === "running" ? "rgba(255,255,255,0.13)" : "rgba(255,255,255,0.065)"
  ctx.lineWidth = status === "failed" ? 1.5 : 1
  ctx.stroke()

  // Its stack's name, and how it went.
  const nameFont = sans(13, 500)
  write(ctx, fit(ctx, stack?.name ?? cell.stack, r.w - 48, nameFont), r.x + 12, r.y + 24, nameFont, status === "failed" ? "#fca5a5" : C.soft)
  if (done) glyph(ctx, status === "planned" ? "ok" : status === "refused" ? "refused" : "bad", r.x + r.w - 19, r.y + 19, 7.5, settle)
  else if (isLive(d.model)) write(ctx, formatMs(rt - cell.t0!, true), r.x + r.w - 12, r.y + 24, mono(12), C.dim, "right")

  // The plugins, as marks.
  const refused = status === "refused"
  const top = r.y + 34
  const bottom = r.y + r.h - (refused ? 50 : 22)
  if (pluginIds.length === 0) {
    const cy = (top + bottom) / 2
    chip(d, "base", r.x + r.w / 2, cy, 24, { alpha: done ? 0.85 : 0.3, pop: done ? clamp(since / 0.16) || 0.001 : 1, ghost: !done })
    if (done) write(ctx, "base only", r.x + r.w / 2, cy + 30, sans(11.5), C.dim, "center")
  } else {
    const size = 24
    const gap = 7
    const most = Math.max(1, Math.floor((r.w - 20 + gap) / (size + gap)))
    const rows = Math.ceil(pluginIds.length / most)
    const perRow = Math.ceil(pluginIds.length / rows)
    const rowGap = 8
    const blockH = rows * size + (rows - 1) * rowGap
    const y0 = (top + bottom) / 2 - blockH / 2 + size / 2
    pluginIds.forEach((id, i) => {
      const row = Math.floor(i / perRow)
      const inRow = Math.min(perRow, pluginIds.length - row * perRow)
      const col = i - row * perRow
      const cx = r.x + r.w / 2 + (col - (inRow - 1) / 2) * (size + gap)
      const cy = y0 + row * (size + rowGap)
      const state: CellPlugin | undefined = result?.plugins[i]
      const key = d.assets.keyOf(id)
      const lit = lightTime(d, cell, id, i, rt)
      if (refused && done) {
        const blocks = state?.state === "blocks"
        chip(d, key, cx, cy, size, { alpha: blocks ? 1 : 0.28, ...(blocks ? { ring: C.warn } : {}), pop: clamp(since / 0.16) || 0.001 })
      } else if (!lit) chip(d, key, cx, cy, size, { ghost: true })
      else {
        const pop = clamp((scene.t - lit.at) / 0.16)
        const failed = lit.failed || (done && state?.state === "failed")
        const quiet = done && state?.state === "quiet"
        chip(d, key, cx, cy, size, { pop: pop || 0.001, alpha: quiet ? 0.42 : 1, ...(failed ? { ring: C.bad } : {}) })
      }
    })
  }

  // Under them: the image's layers, the refusal, or how far it got.
  if (refused && done) {
    const sheet = { x: r.x + 10, y: r.y + r.h - 44 + (1 - settle) * 8, w: r.w - 20, h: 34 }
    ctx.save()
    ctx.globalAlpha *= settle
    round(ctx, sheet, 9)
    ctx.fillStyle = "#222226"
    ctx.fill()
    ctx.strokeStyle = "rgba(255,255,255,0.07)"
    ctx.stroke()
    const blocking = result.plugins.find((p) => p.state === "blocks")
    const needs = result.refusal?.needs
    const words = needs ? `needs ${CAPABILITY_WORDS[needs] ?? needs}` : (result.refusal?.message.replace(/^profile \S+: /, "") ?? "refused")
    let tx = sheet.x + 12
    if (blocking) {
      chip(d, d.assets.keyOf(blocking.id), sheet.x + 21, sheet.y + sheet.h / 2, 18)
      tx = sheet.x + 36
    }
    // As large as fits, down to 10 px, then cut.
    const room = sheet.x + sheet.w - tx - 8
    let size = 12
    ctx.font = sans(size, 500)
    while (size > 10 && ctx.measureText(words).width > room) ctx.font = sans((size -= 0.5), 500)
    const font = sans(size, 500)
    write(ctx, fit(ctx, words, room, font), tx, sheet.y + sheet.h / 2 + 4.5, font, "#d4d4d8")
    ctx.restore()
  } else if (done && result.plan) {
    const bar = { x: r.x + 12, y: r.y + r.h - 15, w: (r.w - 24) * easeOut(settle), h: 4 }
    const layers = result.plan.layers
    const weights = layers.map((l) => 1 + Math.sqrt(l.commands))
    const total = weights.reduce((a, b) => a + b, 0)
    ctx.save()
    round(ctx, bar, 2)
    ctx.clip()
    let x = bar.x
    layers.forEach((layer, i) => {
      const w = ((r.w - 24) * weights[i]!) / total
      ctx.fillStyle = layerColor(d, layer.id)
      ctx.globalAlpha = 0.9
      ctx.fillRect(x, bar.y, Math.max(0, w - 2), bar.h)
      x += w
    })
    ctx.restore()
  } else if (!done && isLive(d.model)) {
    const expected = result ? result.checks.length : pluginIds.length + 5
    const progress = clamp(cell.checks.filter((c) => c.t <= rt).length / Math.max(1, expected))
    const bar = { x: r.x + 12, y: r.y + r.h - 15, w: r.w - 24, h: 3 }
    round(ctx, bar, 1.5)
    ctx.fillStyle = "rgba(255,255,255,0.07)"
    ctx.fill()
    round(ctx, { ...bar, w: Math.max(3, bar.w * progress) }, 1.5)
    ctx.fillStyle = "rgba(228,228,231,0.55)"
    ctx.fill()
  }
}

const drawHeader = (d: Draw, scene: Scene) => {
  const { ctx, model } = d
  const live = isLive(model)
  const done = model.info.ids.filter((id) => {
    const c = model.cells.get(id)
    return c?.t1 !== undefined && c.result !== undefined && scene.rt >= c.t1
  }).length
  const failed = model.info.ids.filter((id) => {
    const c = model.cells.get(id)
    return c?.result?.status === "failed" && c.t1 !== undefined && scene.rt >= c.t1
  }).length
  write(ctx, formatMs(scene.rt, live), 64, 104, mono(62, 400), "#ededed")
  write(ctx, `${done} / ${model.info.ids.length} ${live ? "sandboxes" : "cells"}`, W - 64, 104, mono(62, 400), "#ededed", "right")
  write(ctx, model.info.title, W / 2, 76, sans(22, 500), C.text, "center")
  write(ctx, d.speedLabel, W / 2, 104, sans(17), "#6f6f78", "center")
  if (failed) {
    const label = `${failed} failed`
    ctx.font = mono(20, 500)
    write(ctx, label, W - 64, 136, mono(20, 500), C.bad, "right")
  }
}

const drawGrid = (d: Draw, scene: Scene) => {
  for (const [id, r] of d.layout.providers) drawProviderTile(d, id, r)
  for (const id of d.model.info.ids) {
    const r = d.layout.tiles.get(id)
    const cell = d.model.cells.get(id)
    if (r && cell) drawTile(d, scene, cell, r)
  }
  // Tiles of stacks this run doesn't have.
  for (const [id, r] of d.layout.tiles) {
    if (d.model.cells.has(id)) continue
    round(d.ctx, r, 11)
    d.ctx.fillStyle = "#0f0f10"
    d.ctx.fill()
  }
}

// ---------------------------------------------------------------- a cell, whole

const CARD: Rect = { x: 192, y: 34, w: 1536, h: 940 }

const section = (ctx: CanvasRenderingContext2D, label: string, x: number, y: number) => {
  ctx.save()
  ctx.letterSpacing = "1.6px"
  write(ctx, label, x, y, sans(13, 600), "#63636b")
  ctx.restore()
}

const pill = (ctx: CanvasRenderingContext2D, label: string, x: number, y: number, font: string, color = "#c9c9d1") => {
  ctx.font = font
  const w = ctx.measureText(label).width + 24
  round(ctx, { x, y, w, h: 32 }, 8)
  ctx.fillStyle = "#1a1a1d"
  ctx.fill()
  ctx.strokeStyle = "rgba(255,255,255,0.06)"
  ctx.lineWidth = 1
  ctx.stroke()
  write(ctx, label, x + 12, y + 21.5, font, color)
  return w
}

const pluginNote = (d: Draw, p: CellPlugin, cell: CellTrack, rt: number): { text: string; color: string } => {
  if (isLive(d.model) && cell.result?.status !== "refused") {
    const check = cell.checks.find((c) => c.plugin === p.id)
    if (!check || check.t > rt) return { text: "waiting", color: C.dim }
    return { text: check.ok ? `${check.label} · ${formatMs(check.t - (cell.t0 ?? 0), true)}` : (check.detail ?? check.label), color: check.ok ? C.soft : C.bad }
  }
  switch (p.state) {
    case "counts":
      return { text: p.adds ? `adds ${p.adds}` : "changes the plan", color: C.soft }
    case "quiet":
      return { text: (p.note ?? "changes nothing, as expected").replace(/^a client: /, "client: "), color: C.dim }
    case "blocks":
      return { text: "the provider can't run it", color: C.warn }
    case "failed":
      return { text: p.note ?? "failed", color: C.bad }
    default:
      return { text: "not checked: the stack was refused", color: C.dim }
  }
}

/** The card of a cell, in card coordinates (CARD.w × CARD.h). */
const drawCard = (d: Draw, scene: Scene, cell: CellTrack, contentAlpha: number) => {
  const { ctx, model } = d
  const result = cell.result
  const p = providerOf(d, cell.provider)
  const stack = stackOf(d, cell.stack)
  const live = isLive(model)
  const rt = scene.rt

  round(ctx, { x: 0, y: 0, w: CARD.w, h: CARD.h }, 28)
  ctx.fillStyle = "#121214"
  ctx.fill()
  const sheen = ctx.createLinearGradient(0, 0, 0, 200)
  sheen.addColorStop(0, "rgba(255,255,255,0.035)")
  sheen.addColorStop(1, "rgba(255,255,255,0)")
  ctx.fillStyle = sheen
  ctx.fill()
  ctx.strokeStyle = result?.status === "failed" ? "rgba(248,113,113,0.5)" : "rgba(255,255,255,0.09)"
  ctx.lineWidth = 1.5
  ctx.stroke()

  ctx.save()
  ctx.globalAlpha *= contentAlpha
  // The title: provider, stack, what it is for, and how it went.
  if (p) chip(d, p.mark, 76, 76, 56)
  write(ctx, p?.name ?? cell.provider, 124, 62, sans(20, 500), "#8b8b93")
  write(ctx, stack?.name ?? cell.stack, 124, 102, sans(36, 650), "#fafafa")
  if (stack) write(ctx, fit(ctx, stack.about, 900, sans(17)), 124, 132, sans(17), C.dim)
  if (result) {
    const color = result.status === "failed" ? C.bad : result.status === "refused" ? C.soft : C.ok
    const took = (cell.t1 ?? 0) - (cell.t0 ?? 0)
    const label = result.status === "refused" ? "refused as expected" : `${statusWord(model, result)} in ${live ? formatMs(took, true) : `${took.toFixed(1)} ms`}`
    ctx.font = sans(18, 550)
    const w = ctx.measureText(label).width + 56
    const pr = { x: CARD.w - 48 - w, y: 54, w, h: 44 }
    round(ctx, pr, 22)
    ctx.fillStyle = result.status === "failed" ? "rgba(248,113,113,0.12)" : result.status === "refused" ? "rgba(161,161,170,0.10)" : "rgba(74,222,128,0.10)"
    ctx.fill()
    ctx.beginPath()
    ctx.arc(pr.x + 24, pr.y + 22, 5, 0, Math.PI * 2)
    ctx.fillStyle = color
    ctx.fill()
    write(ctx, label, pr.x + 40, pr.y + 28.5, sans(18, 550), "#ececef")
  }
  ctx.fillStyle = "rgba(255,255,255,0.06)"
  ctx.fillRect(48, 166, CARD.w - 96, 1)

  const refused = result?.status === "refused"
  ctx.save()
  if (refused) ctx.globalAlpha *= 0.16

  // Three columns: the image, the plugins, the checks.
  const c1 = 48
  const c2 = 536
  const c3 = 1076
  const top = 214
  const footer = CARD.h - 176
  const avail = footer - top - 24

  section(ctx, "IMAGE", c1, top)
  const layers = result?.plan?.layers ?? []
  const lh = Math.min(54, avail / Math.max(1, layers.length))
  layers.forEach((layer, i) => {
    const y = top + 22 + i * lh
    const bar = { x: c1, y, w: 440, h: lh - 10 }
    round(ctx, bar, 11)
    ctx.fillStyle = "#19191c"
    ctx.fill()
    ctx.fillStyle = layerColor(d, layer.id)
    round(ctx, { x: c1 + 14, y: y + (lh - 10) / 2 - 5, w: 10, h: 10 }, 3)
    ctx.fill()
    write(ctx, layer.id, c1 + 38, y + (lh - 10) / 2 + 6.5, mono(18), "#e4e4e7")
    write(ctx, `${layer.commands} ${layer.commands === 1 ? "line" : "lines"}`, c1 + 440 - 16, y + (lh - 10) / 2 + 6, mono(14), "#6b6b73", "right")
  })
  if (!layers.length && !refused) write(ctx, "no image layers", c1, top + 48, sans(17), C.dim)

  section(ctx, "PLUGINS", c2, top)
  const plugins: ReadonlyArray<CellPlugin> = result?.plugins ?? pluginsOf(d, cell).map((id) => ({ id, factory: id, state: "waiting" as const }))
  const ph = Math.min(60, avail / Math.max(1, plugins.length))
  plugins.forEach((plugin, i) => {
    const y = top + 22 + i * ph
    const key = d.assets.keyOf(plugin.id)
    const lit = lightTime(d, cell, plugin.id, 0, rt)
    const dark = live && !refused && !lit
    chip(d, key, c2 + 20, y + 20, 40, { alpha: dark ? 0.35 : plugin.state === "quiet" ? 0.5 : 1, ...(plugin.state === "failed" ? { ring: C.bad } : plugin.state === "blocks" ? { ring: C.warn } : {}) })
    write(ctx, fit(ctx, markName(d, plugin.id), 420, sans(19, 550)), c2 + 56, y + 16, sans(19, 550), dark ? "#8b8b93" : "#f4f4f5")
    const note = pluginNote(d, plugin, cell, rt)
    write(ctx, fit(ctx, note.text, 430, sans(15)), c2 + 56, y + 38, sans(15), note.color)
  })
  if (!plugins.length) write(ctx, "none: the base only", c2, top + 48, sans(17), C.dim)

  section(ctx, "CHECKS", c3, top)
  const checks: CheckResult[] = (live ? cell.checks.filter((c) => !c.plugin) : cell.checks).filter((c) => c.t <= rt || !live)
  const ch = Math.min(66, avail / Math.max(1, checks.length))
  checks.forEach((check, i) => {
    const y = top + 22 + i * ch
    glyph(ctx, check.ok ? "ok" : "bad", c3 + 12, y + 14, 12)
    write(ctx, fit(ctx, check.label, 300, sans(18, 500)), c3 + 36, y + 20, sans(18, 500), "#e4e4e7")
    const at = check.t - (cell.t0 ?? 0)
    write(ctx, live ? formatMs(at, true) : `+${at.toFixed(1)} ms`, c3 + 412, y + 20, mono(14), "#6b6b73", "right")
    if (check.detail && (!check.ok || check.id === "outcome")) {
      const lines = wrap(ctx, check.detail, 370, sans(14), check.ok ? 1 : 2)
      lines.forEach((line, k) => write(ctx, line, c3 + 36, y + 42 + k * 18, sans(14), check.ok ? C.dim : "#fca5a5"))
    }
  })

  // The footer: the boot, or for a live run, where the time went.
  ctx.fillStyle = "rgba(255,255,255,0.06)"
  ctx.fillRect(48, footer, CARD.w - 96, 1)
  if (live && !refused && cell.t0 !== undefined) {
    section(ctx, "TIMELINE", 48, footer + 44)
    const all = cell.checks.filter((c) => c.t <= rt)
    const end = Math.max(cell.t1 ?? rt, rt)
    const span = Math.max(1, (cell.t1 ?? end) - cell.t0)
    const bar = { x: 200, y: footer + 30, w: CARD.w - 248, h: 18 }
    round(ctx, bar, 6)
    ctx.fillStyle = "#18181b"
    ctx.fill()
    let from = cell.t0
    for (const c of all) {
      const x0 = bar.x + ((from - cell.t0) / span) * bar.w
      const x1 = bar.x + ((c.t - cell.t0) / span) * bar.w
      ctx.fillStyle = !c.ok ? C.bad : c.plugin ? (ACCENT[d.assets.keyOf(c.plugin)] ?? "#a1a1aa") : "#4a4a52"
      round(ctx, { x: x0 + 1, y: bar.y, w: Math.max(2, x1 - x0 - 2), h: bar.h }, 4)
      ctx.fill()
      if (x1 - x0 > 70 && !c.plugin) write(ctx, c.id, (x0 + x1) / 2, bar.y + 46, sans(14), C.dim, "center")
      from = c.t
    }
    write(ctx, `${formatMs(span, true)} from asked to removed`, bar.x, footer + 118, sans(15), C.dim)
  } else {
    const steps = (label: string, list: ReadonlyArray<string>, y: number) => {
      section(ctx, label, 48, y + 21)
      let x = 200
      for (const step of list) {
        if (x > CARD.w - 140) {
          write(ctx, `+${list.length - list.indexOf(step)}`, x, y + 21.5, mono(15), C.dim)
          break
        }
        x += pill(ctx, step, x, y, mono(15)) + 8
      }
      if (!list.length) write(ctx, "none", x, y + 21.5, sans(15), C.dim)
    }
    steps("BOOT", result?.plan?.boot ?? [], footer + 32)
    steps("AFTER READY", result?.plan?.post ?? [], footer + 84)
  }
  ctx.restore()

  // A refusal is said the way an app says it can't: a sheet over the rest.
  if (refused && result) {
    const dw = 680
    const dh = 300
    const dx = (CARD.w - dw) / 2
    const dy = (CARD.h - dh) / 2 - 10
    ctx.save()
    ctx.shadowColor = "rgba(0,0,0,0.55)"
    ctx.shadowBlur = 80
    ctx.shadowOffsetY = 18
    round(ctx, { x: dx, y: dy, w: dw, h: dh }, 22)
    ctx.fillStyle = "#1c1c1f"
    ctx.fill()
    ctx.restore()
    round(ctx, { x: dx, y: dy, w: dw, h: dh }, 22)
    ctx.strokeStyle = "rgba(255,255,255,0.1)"
    ctx.lineWidth = 1
    ctx.stroke()
    const blocking = result.plugins.find((x) => x.state === "blocks")
    if (blocking) chip(d, d.assets.keyOf(blocking.id), dx + 40 + 30, dy + 40 + 30, 60)
    const who = blocking ? markName(d, blocking.id) : (stack?.name ?? cell.stack)
    const needs = result.refusal?.needs
    const title = needs && PROFILE_NEEDS.has(needs) ? `${who} needs ${CAPABILITY_WORDS[needs] ?? needs}` : `${p?.name ?? cell.provider} can't run ${who}`
    write(ctx, fit(ctx, title, dw - 80, sans(30, 650)), dx + 40, dy + 148, sans(30, 650), "#fafafa")
    const message = (result.refusal?.message ?? "refused").replace(/^profile \S+: /, "")
    wrap(ctx, message, dw - 80, sans(18), 2).forEach((line, k) => write(ctx, line, dx + 40, dy + 182 + k * 26, sans(18), C.soft))
    const label = "Refused as expected"
    ctx.font = sans(17, 550)
    const bw = ctx.measureText(label).width + 62
    const b = { x: dx + dw - 40 - bw, y: dy + dh - 40 - 42, w: bw, h: 42 }
    round(ctx, b, 12)
    ctx.fillStyle = "#2b2b30"
    ctx.fill()
    write(ctx, label, b.x + 18, b.y + 27, sans(17, 550), "#ededed")
    glyph(ctx, "ok", b.x + bw - 24, b.y + 21, 9)
  }
  ctx.restore()
}

const drawSpot = (d: Draw, scene: Scene, spot: NonNullable<Scene["spot"]>) => {
  const { ctx, model } = d
  const cell = model.cells.get(spot.id)
  const from = d.layout.tiles.get(spot.id)
  if (!cell || !from) return
  const k = spot.zoom
  const rect = { x: lerp(from.x, CARD.x, k), y: lerp(from.y, CARD.y, k), w: lerp(from.w, CARD.w, k), h: lerp(from.h, CARD.h, k) }
  // The card is drawn at its size, scaled to where it is.
  ctx.save()
  ctx.translate(rect.x, rect.y)
  ctx.scale(rect.w / CARD.w, rect.h / CARD.h)
  drawCard(d, scene, cell, clamp((k - 0.35) / 0.5) * spot.fresh)
  ctx.restore()
  if (k > 0.85) {
    ctx.save()
    ctx.globalAlpha = clamp((k - 0.85) / 0.15)
    const p = providerOf(d, cell.provider)
    const s = stackOf(d, cell.stack)
    write(ctx, `${s?.name ?? cell.stack} on ${p?.name ?? cell.provider}`, CARD.x + 4, 1028, sans(26, 500), C.text)
    const index = model.info.ids.indexOf(spot.id) + 1
    const pad = (n: number) => String(n).padStart(3, "0")
    write(ctx, `${pad(index)} / ${pad(model.info.ids.length)}`, CARD.x + CARD.w - 4, 1028, mono(22), C.dim, "right")
    ctx.restore()
  }
}

// ---------------------------------------------------------------- the summary

const drawOverlay = (d: Draw, a: number) => {
  const { ctx, model } = d
  ctx.fillStyle = `rgba(11,11,12,${0.78 * a})`
  ctx.fillRect(0, 0, W, H)
  if (a <= 0) return
  // Darker behind the words, so they read over the grid.
  const glow = ctx.createRadialGradient(W / 2, 560, 60, W / 2, 560, 720)
  glow.addColorStop(0, `rgba(11,11,12,${0.72 * a})`)
  glow.addColorStop(1, "rgba(11,11,12,0)")
  ctx.fillStyle = glow
  ctx.fillRect(0, 0, W, H)
  const live = isLive(model)
  const results = model.info.ids.map((id) => model.cells.get(id)?.result).filter((r) => r !== undefined)
  const planned = results.filter((r) => r.status === "planned").length
  const refused = results.filter((r) => r.status === "refused").length
  const failed = results.filter((r) => r.status === "failed").length
  const ms = model.ms ?? model.latest
  ctx.save()
  ctx.globalAlpha = a
  const rise = (1 - a) * 16
  const headline = `${results.length} ${live ? "sandboxes" : "cells"} in ${live ? formatMs(ms, true) : `${(ms / 1000).toFixed(2)} s`}`
  write(ctx, headline, W / 2, 516 + rise, sans(92, 500), "#fafafa", "center")
  const parts: Array<[string, string]> = [
    [`${model.info.stacks.length} stacks × ${model.info.providers.length} providers`, C.soft],
    [`${planned} ${live ? "passed" : "planned"}`, C.soft],
    ...(refused ? ([[`${refused} refused as expected`, C.soft]] as Array<[string, string]>) : []),
    ...(failed ? ([[`${failed} failed`, C.bad]] as Array<[string, string]>) : []),
  ]
  ctx.font = sans(26)
  const sep = "  ·  "
  const total = parts.reduce((w, [s], i) => w + ctx.measureText(s).width + (i ? ctx.measureText(sep).width : 0), 0)
  let x = W / 2 - total / 2
  parts.forEach(([s, color], i) => {
    if (i) {
      write(ctx, sep, x, 574 + rise, sans(26), "#52525b")
      x += ctx.measureText(sep).width
    }
    write(ctx, s, x, 574 + rise, sans(26), color)
    x += ctx.measureText(s).width
  })
  const third =
    model.info.tier === "plan"
      ? "real engine, real plugins, nothing started, nothing reached"
      : model.info.tier === "life"
        ? "made, slept, woken and removed by the real engine, plugins and providers  ·  their clouds in memory"
        : model.info.tier === "boot"
          ? "each boot run in a Linux container of its own  ·  stand-ins for what plugins install"
        : `made, booted, checked, slept, woke and removed${model.info.sample ? "  ·  sample data, not a real run" : ""}`
  write(ctx, third, W / 2, 614 + rise, sans(26), model.info.sample ? "#8b8b93" : C.soft, "center")
  ctx.restore()
}

// ---------------------------------------------------------------- a frame

export const drawFrame = (d: Draw, scene: Scene) => {
  const { ctx } = d
  ctx.fillStyle = C.bg
  ctx.fillRect(0, 0, W, H)
  const spot = scene.spot
  const gridAlpha = spot ? 1 - easeInOut(clamp(spot.zoom * 1.25)) : 1
  if (gridAlpha > 0) {
    ctx.save()
    ctx.globalAlpha = gridAlpha
    drawHeader(d, scene)
    drawGrid(d, scene)
    ctx.restore()
  }
  if (spot) drawSpot(d, scene, spot)
  if (scene.overlay > 0) drawOverlay(d, scene.overlay)
}
