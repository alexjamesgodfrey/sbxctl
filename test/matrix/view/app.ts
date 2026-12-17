/**
 * The page: the stage (stage.ts) drawn to fit the window, fed by the server (view.ts) or by what the
 * standalone page carries inline.
 *
 * - live: a run of this checkout streams in and is drawn as it happens, then toured
 * - film: a finished run played as its film (timeline.ts), the sample or a replay
 * - browse: the grid as a run left it; click a cell to see it whole, ← → for the next, Esc back
 *
 * With ?export=video or ?export=stills it draws the film frame by frame for the server to keep,
 * and nothing else (view.ts --export runs it in a headless Chrome).
 */
import type { MatrixEvent } from "../events.ts"
import { loadAssets, type AssetBundle, type Assets } from "./assets.ts"
import { apply, isLive, modelOf, newModel, statusWord, type RunModel } from "./model.ts"
import { sampleEvents } from "./sample.ts"
import { drawFrame, formatMs, H, hitTest, layoutOf, MONO, SANS, W, type Draw, type Layout } from "./stage.ts"
import { easeInOut, INTRO, sceneAt, timelineOf, type Scene, type Timeline } from "./timeline.ts"

interface Inline {
  readonly assets: AssetBundle
  readonly plan: MatrixEvent[]
}
declare global {
  interface Window {
    __MATRIX__?: Inline
  }
}

const inline = window.__MATRIX__
const params = new URLSearchParams(location.search)
const exporting = params.get("export")
const canvas = document.getElementById("stage") as HTMLCanvasElement
const ctx = canvas.getContext("2d")!
const bar = document.getElementById("bar") as HTMLDivElement
const tip = document.getElementById("tip") as HTMLDivElement
const statusText = document.getElementById("status") as HTMLSpanElement

const get = async <T>(path: string): Promise<T | undefined> => {
  try {
    const res = await fetch(path)
    return res.ok ? ((await res.json()) as T) : undefined
  } catch {
    return undefined
  }
}

// ---------------------------------------------------------------- state

type Mode =
  | { kind: "idle" }
  | { kind: "live"; wallBegin: number; tl?: Timeline }
  | { kind: "film"; startedAt: number; tl: Timeline }
  | { kind: "browse" }

let assets: Assets
let model: RunModel | undefined
let layout: Layout | undefined
let mode: Mode = { kind: "idle" }
let tour = true
let hover: string | undefined
let manual: { id: string; opened: number; closing?: number } | undefined
let planEvents: MatrixEvent[] | undefined
let showing: "plan" | "sample" = "plan"

const setModel = (m: RunModel) => {
  model = m
  layout = layoutOf(m)
}

const filmOf = (m: RunModel) => timelineOf(m, { tour })

const play = (events: MatrixEvent[], which: "plan" | "sample") => {
  showing = which
  manual = undefined
  const m = modelOf(events)
  setModel(m)
  mode = { kind: "film", startedAt: performance.now(), tl: filmOf(m) }
  renderBar()
}

const playSample = () => {
  if (!planEvents) return
  play(sampleEvents(modelOf(planEvents)), "sample")
}

// ---------------------------------------------------------------- what is drawn now

const now = () => performance.now()

const speedLabel = (tl: Pick<Timeline, "speed">) =>
  `${tl.speed <= 1.01 ? "real time, not sped up" : `sped up ${Math.round(tl.speed)}×`}${model?.info.sample ? "  ·  sample data" : ""}`

const sceneNow = (): { scene: Scene; tl: Pick<Timeline, "intro" | "speed"> } | undefined => {
  if (!model) return undefined
  const ms = model.ms ?? model.latest
  let scene: Scene
  let tl: Pick<Timeline, "intro" | "speed"> = { intro: INTRO, speed: 1 }
  if (mode.kind === "live") {
    const t = INTRO + (now() - mode.wallBegin) / 1000
    if (mode.tl) {
      tl = mode.tl
      scene = sceneAt(mode.tl, model, t)
      if (t > mode.tl.total) toBrowse()
    } else scene = { t, rt: Math.max(0, Math.min((t - INTRO) * 1000, model.ms ?? Infinity)), overlay: 0 }
  } else if (mode.kind === "film") {
    tl = mode.tl
    const t = (now() - mode.startedAt) / 1000
    scene = sceneAt(mode.tl, model, Math.min(t, mode.tl.total))
  } else {
    const t = 1e6
    scene = { t, rt: mode.kind === "browse" ? ms : 0, overlay: 0 }
    if (mode.kind === "browse" && model.ms !== undefined) tl = { intro: INTRO, speed: 1 }
  }
  if (manual && (mode.kind === "browse" || mode.kind === "idle")) {
    const opening = easeInOut(Math.min(1, (now() - manual.opened) / 260))
    const zoom = manual.closing === undefined ? opening : 1 - easeInOut(Math.min(1, (now() - manual.closing) / 260))
    if (manual.closing !== undefined && zoom <= 0) manual = undefined
    else scene = { ...scene, spot: { id: manual.id, zoom, fresh: 1 } }
  }
  return { scene, tl }
}

const toBrowse = () => {
  mode = { kind: "browse" }
  renderBar()
}

// ---------------------------------------------------------------- drawing to the window

let view = { s: 1, x: 0, y: 0, dpr: 1 }
const resize = () => {
  const dpr = window.devicePixelRatio || 1
  const cw = window.innerWidth
  const ch = window.innerHeight
  canvas.width = Math.round(cw * dpr)
  canvas.height = Math.round(ch * dpr)
  canvas.style.width = `${cw}px`
  canvas.style.height = `${ch}px`
  const s = Math.min(cw / W, ch / H)
  view = { s, x: (cw - W * s) / 2, y: (ch - H * s) / 2, dpr }
}

const frame = () => {
  requestAnimationFrame(frame)
  if (!model || !layout || !assets) return
  const current = sceneNow()
  if (!current) return
  ctx.setTransform(1, 0, 0, 1, 0, 0)
  ctx.fillStyle = "#0b0b0c"
  ctx.fillRect(0, 0, canvas.width, canvas.height)
  ctx.setTransform(view.s * view.dpr, 0, 0, view.s * view.dpr, view.x * view.dpr, view.y * view.dpr)
  const d: Draw = { ctx, model, assets, layout, tl: current.tl, scale: view.s * view.dpr, ...(hover ? { hover } : {}), speedLabel: speedLabel(current.tl) }
  drawFrame(d, current.scene)
}

// ---------------------------------------------------------------- the server

const connect = () => {
  if (inline) return
  const source = new EventSource("/events")
  source.onmessage = (message) => {
    const event = JSON.parse(message.data) as MatrixEvent | { type: "status"; text: string }
    if (event.type === "status") {
      serverStatus = event.text
      renderBar()
      return
    }
    if (event.type === "begin") {
      setModel(newModel(event))
      manual = undefined
      showing = "plan"
      mode = { kind: "live", wallBegin: now() }
      renderBar()
      return
    }
    if (!model || mode.kind !== "live") return
    apply(model, event)
    if (event.type === "end") {
      planEvents = [...model.events]
      const t = INTRO + (now() - mode.wallBegin) / 1000
      mode.tl = timelineOf(model, { tour, holdFrom: t, realTime: true })
      if (!tour) mode.tl = { ...mode.tl, total: t }
      renderBar()
    }
  }
}

let serverStatus = ""
const runNow = async () => {
  if (inline) return
  await fetch("/run", { method: "POST" })
}

// ---------------------------------------------------------------- the bar and the tip

const button = (label: string, onClick: () => void, active = false, title = "") => {
  const b = document.createElement("button")
  b.textContent = label
  if (active) b.className = "on"
  if (title) b.title = title
  b.onclick = (e) => {
    e.stopPropagation()
    onClick()
  }
  return b
}

const renderBar = () => {
  bar.querySelectorAll("button").forEach((b) => b.remove())
  const items: HTMLButtonElement[] = []
  if (!inline) items.push(button("Run", runNow, false, "Run every cell of this checkout now (R)"))
  items.push(
    button(
      "Last run",
      () => planEvents && play(planEvents, "plan"),
      showing === "plan" && mode.kind !== "live",
      "Replay the last run (Space)",
    ),
  )
  items.push(button("Sample: live run", playSample, showing === "sample", "Sample data for the live tier: real sandboxes, made up (S)"))
  items.push(button(tour ? "Tour on" : "Tour off", () => ((tour = !tour), renderBar()), tour, "After a run, show some cells whole and the summary (T)"))
  if (!inline) items.push(button("Export video", () => void exportVideo(), false, "An MP4 of the film, 1920×1080 at 60 fps (E)"))
  for (const b of items.reverse()) bar.prepend(b)
  const what = model ? `${model.info.sample ? "sample data" : model.info.tier === "life" ? "lifecycle" : isLive(model) ? "live" : "plan"} · ${model.ms !== undefined ? formatMs(model.ms, isLive(model)) : "running"}` : "no run yet"
  statusText.textContent = [what, serverStatus].filter(Boolean).join("  ·  ")
}

let idleTimer: number | undefined
const wake = () => {
  bar.classList.add("shown")
  window.clearTimeout(idleTimer)
  idleTimer = window.setTimeout(() => bar.classList.remove("shown"), 2600)
}

const stageAt = (e: MouseEvent) => ({ x: (e.clientX - view.x) / view.s, y: (e.clientY - view.y) / view.s })

const showTip = (e: MouseEvent, id: string, kind: "cell" | "provider") => {
  if (!model) return
  let html = ""
  if (kind === "provider") {
    const p = model.info.providers.find((x) => x.id === id)
    if (!p) return
    html = `<b>${p.name}</b><span>${p.capabilities.join(", ") || "no capabilities"}</span>`
  } else {
    const cell = model.cells.get(id)
    const stack = model.info.stacks.find((s) => s.id === cell?.stack)
    const provider = model.info.providers.find((p) => p.id === cell?.provider)
    const r = cell?.result
    const bad = r?.checks.filter((c) => !c.ok) ?? []
    const words = r ? statusWord(model, r) : cell?.t0 !== undefined ? "running" : "waiting"
    const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!)
    html = `<b>${esc(stack?.name ?? "")} on ${esc(provider?.name ?? "")}</b><span>${esc(words)}${r?.refusal && r.status === "refused" ? `: ${esc(r.refusal.message.replace(/^profile \S+: /, ""))}` : ""}</span>${bad.map((c) => `<span class="bad">${esc(c.label)}: ${esc(c.detail ?? "")}</span>`).join("")}`
  }
  tip.innerHTML = html
  tip.style.left = `${Math.min(e.clientX + 14, window.innerWidth - 340)}px`
  tip.style.top = `${e.clientY + 16}px`
  tip.classList.add("shown")
}

canvas.addEventListener("mousemove", (e) => {
  wake()
  if (!layout || manual) {
    hover = undefined
    tip.classList.remove("shown")
    return
  }
  const { x, y } = stageAt(e)
  const hit = hitTest(layout, x, y)
  const browsing = mode.kind === "browse" || (mode.kind === "live" && !mode.tl)
  hover = hit?.kind === "cell" && browsing ? hit.id : undefined
  canvas.style.cursor = hover ? "pointer" : "default"
  if (hit && browsing) showTip(e, hit.id, hit.kind)
  else tip.classList.remove("shown")
})
canvas.addEventListener("mouseleave", () => {
  hover = undefined
  tip.classList.remove("shown")
})
canvas.addEventListener("click", (e) => {
  if (!layout || !model) return
  if (mode.kind === "film" || (mode.kind === "live" && mode.tl)) {
    toBrowse()
    return
  }
  if (manual) {
    if (manual.closing === undefined) manual.closing = now()
    return
  }
  const { x, y } = stageAt(e)
  const hit = hitTest(layout, x, y)
  if (hit?.kind === "cell" && model.cells.get(hit.id)?.result) {
    manual = { id: hit.id, opened: now() }
    tip.classList.remove("shown")
  }
})

const step = (by: number) => {
  if (!manual || !model) return
  const ids = model.info.ids.filter((id) => model!.cells.get(id)?.result)
  const at = ids.indexOf(manual.id)
  manual = { id: ids[(at + by + ids.length) % ids.length]!, opened: now() - 260 }
}

window.addEventListener("keydown", (e) => {
  wake()
  if (e.key === "Escape") {
    if (manual && manual.closing === undefined) manual.closing = now()
    else if (mode.kind !== "browse") toBrowse()
  } else if (e.key === "ArrowRight") step(1)
  else if (e.key === "ArrowLeft") step(-1)
  else if (e.key === "r" || e.key === "R") void runNow()
  else if (e.key === "s" || e.key === "S") playSample()
  else if (e.key === " ") {
    e.preventDefault()
    if (showing === "sample") playSample()
    else if (planEvents) play(planEvents, "plan")
  } else if (e.key === "t" || e.key === "T") {
    tour = !tour
    renderBar()
  } else if (e.key === "e" || e.key === "E") void exportVideo()
})
window.addEventListener("mousemove", wake)
window.addEventListener("resize", resize)

// ---------------------------------------------------------------- export

/** Draws film frames at 1920×1080 and hands each to the server, which keeps them or encodes them. */
const exportFrames = async (m: RunModel, times: number[], kind: "video" | "stills", fps: number, onProgress: (done: number) => void) => {
  const created = await fetch("/export", { method: "POST", body: JSON.stringify({ kind, fps, sample: m.info.sample === true, ...(params.get("out") ? { out: params.get("out") } : {}) }) })
  if (!created.ok) throw new Error(await created.text())
  const { id } = (await created.json()) as { id: string }
  const off = document.createElement("canvas")
  off.width = W
  off.height = H
  const octx = off.getContext("2d")!
  const tl = timelineOf(m, { tour: true })
  const lay = layoutOf(m)
  const d: Draw = { ctx: octx, model: m, assets, layout: lay, tl, scale: 1, speedLabel: speedLabel(tl) }
  for (let i = 0; i < times.length; i++) {
    octx.setTransform(1, 0, 0, 1, 0, 0)
    drawFrame(d, sceneAt(tl, m, times[i]!))
    const png = await new Promise<Blob>((resolve) => off.toBlob((b) => resolve(b!), "image/png"))
    const put = await fetch(`/export/${id}/${i}`, { method: "PUT", body: png })
    if (!put.ok) throw new Error(await put.text())
    onProgress(i + 1)
  }
  const end = await fetch(`/export/${id}/end`, { method: "POST" })
  if (!end.ok) throw new Error(await end.text())
  return { id, ...((await end.json()) as { file: string }) }
}

const filmTimes = (m: RunModel, fps: number) => {
  const tl = timelineOf(m, { tour: true })
  return Array.from({ length: Math.ceil(tl.total * fps) + 1 }, (_, i) => i / fps)
}

let exportBusy = false
const exportVideo = async () => {
  if (!model || exportBusy || inline) return
  const m = model.ms !== undefined ? model : undefined
  if (!m) return
  exportBusy = true
  const fps = 60
  const times = filmTimes(m, fps)
  try {
    const done = await exportFrames(m, times, "video", fps, (n) => {
      serverStatus = `exporting ${Math.round((100 * n) / times.length)}%`
      renderBar()
    })
    serverStatus = "exported"
    renderBar()
    location.href = `/export/${done.id}/file`
  } catch (error) {
    serverStatus = `export failed: ${(error as Error).message}`
    renderBar()
  } finally {
    exportBusy = false
  }
}

// ---------------------------------------------------------------- start

const fontsReady = async () => {
  await Promise.all([document.fonts.load(`500 24px ${SANS}`), document.fonts.load(`400 24px ${MONO}`), document.fonts.load(`650 24px ${SANS}`)].map((p) => p.catch(() => undefined)))
}

const start = async () => {
  resize()
  const bundle = inline?.assets ?? (await get<AssetBundle>("/assets.json"))
  if (!bundle) throw new Error("no assets: is view.ts serving this page?")
  assets = await loadAssets(bundle)
  await fontsReady()
  planEvents = inline?.plan ?? (await get<MatrixEvent[]>("/last"))

  if (exporting) {
    document.body.classList.add("exporting")
    const events = params.get("data") === "sample" && planEvents ? sampleEvents(modelOf(planEvents)) : planEvents
    if (!events) throw new Error("no run to export")
    const m = modelOf(events)
    const fps = Number(params.get("fps") ?? 60)
    const times = exporting === "stills" ? (params.get("at") ?? "1").split(",").map(Number) : filmTimes(m, fps)
    await exportFrames(m, times, exporting === "stills" ? "stills" : "video", fps, () => {})
    return
  }

  if (planEvents) play(params.get("data") === "sample" ? sampleEvents(modelOf(planEvents)) : planEvents, params.get("data") === "sample" ? "sample" : "plan")
  connect()
  renderBar()
  wake()
  requestAnimationFrame(frame)
}

start().catch((error) => {
  document.body.dataset.error = String(error)
  console.error(error)
  if (exporting) void fetch("/export/failed", { method: "POST", body: String(error) })
})
