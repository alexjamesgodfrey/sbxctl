/**
 * Where the grid puts each cell on the 1920×1080 stage (stage.ts draws them). Kept apart from the
 * drawing, which needs a canvas, so that the tests can read it.
 */
import type { RunModel } from "./model.ts"

export const W = 1920
export const H = 1080

export interface Rect {
  readonly x: number
  readonly y: number
  readonly w: number
  readonly h: number
}

export interface Layout {
  readonly tiles: ReadonlyMap<string, Rect>
  readonly providers: ReadonlyMap<string, Rect>
  /** How much larger than it is drawn a tile is shown: above 1 when there are few cells. */
  readonly scale: number
}

/** The size a tile is drawn at, about what the plan's 48 cells have on the stage: a tile is
 * scaled up only as far as keeps it at least this large where it is drawn, so that its contents
 * (two rows of marks above a refusal) fit. */
const TILE_W = 180
const TILE_H = 131
/** The most a tile is shown at, however few cells there are. */
const MOST_W = 320

/**
 * Each provider is a block: its name in a narrow column down the left, its stacks beside it, up
 * to four to a row. The blocks go as many to a row as makes the tiles largest: two for the plan's
 * twelve stacks, one for a live run's three. Larger tiles are the same drawing, scaled up.
 */
export const layoutOf = (model: RunModel): Layout => {
  const providers = model.info.providers
  const stacks = model.info.stacks
  const cols = Math.min(4, Math.max(1, stacks.length))
  const rowsPerBlock = Math.max(1, Math.ceil(stacks.length / cols))
  const area = { x: 64, y: 158, w: W - 128, h: H - 158 - 46 }
  const gap = 14
  const gx = 46
  const gy = 34
  /** The provider's column, as a part of a tile's width. */
  const pw = 0.62
  const sized = (perRow: number) => {
    const blockRows = Math.ceil(providers.length / perRow)
    const fitW = (area.w - perRow * cols * gap - (perRow - 1) * gx) / (perRow * (cols + pw))
    const fitH = (area.h - blockRows * (rowsPerBlock - 1) * gap - (blockRows - 1) * gy) / (blockRows * rowsPerBlock)
    const tw = Math.min(fitW, fitH * 1.75, MOST_W)
    return { perRow, blockRows, tw, th: Math.min(fitH, tw / 1.3) }
  }
  const { perRow, blockRows, tw, th } = Array.from({ length: Math.max(1, providers.length) }, (_, i) => sized(i + 1)).reduce((best, next) =>
    next.tw * next.th > best.tw * best.th ? next : best,
  )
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
  return { tiles, providers: provs, scale: Math.max(1, Math.min(tw / TILE_W, th / TILE_H)) }
}

/** Where a point of the stage is: a cell, a provider, or nothing. */
export const hitTest = (layout: Layout, x: number, y: number): { kind: "cell" | "provider"; id: string } | undefined => {
  const inside = (r: Rect) => x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h
  for (const [id, r] of layout.tiles) if (inside(r)) return { kind: "cell", id }
  for (const [id, r] of layout.providers) if (inside(r)) return { kind: "provider", id }
  return undefined
}
