#!/usr/bin/env bun
/**
 * The plugin matrix, drawn: a page that runs the matrix of this checkout and shows it filling in,
 * cell by cell, then a few cells whole and the summary. The same frames export as a video.
 *
 *   bun test/matrix/view.ts                       serve the page (http://localhost:4477) and open it
 *   bun test/matrix/view.ts --watch               ... and run again whenever src/ or test/matrix/ changes
 *   bun test/matrix/view.ts --tier life           the lifecycle on the providers' stand-ins; boot: each boot, run
 *   bun test/matrix/view.ts --export film.mp4     the film of a fresh run as an MP4, 1920×1080, 60 fps
 *   bun test/matrix/view.ts --export film.mp4 --sample    the same with sample data for the live tier
 *   bun test/matrix/view.ts --stills DIR --at 0.5,1.4,4   frames of the film, as PNGs
 *   bun test/matrix/view.ts --html page.html      one file that plays the last run and the sample anywhere
 *   bun test/matrix/view.ts --from run.jsonl ...  a run recorded with `run.ts --events`, in place of a new one
 *
 * A run is `bun test/matrix/run.ts --tier T --events` in a process of its own, so it sees the code as it is
 * now. An export draws in a headless Chrome (CHROME=path to choose one) and encodes with ffmpeg.
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, watch, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"
import { parseArgs } from "node:util"
import type { Subprocess } from "bun"
import { marks } from "../../src/control/marks.ts"
import type { MatrixEvent } from "./events.ts"
import page from "./view/index.html"
import type { AssetBundle, MarkInfo } from "./view/bundle.ts"

const ROOT = resolve(import.meta.dir, "../..")
const WORKSPACE = join(ROOT, "src/control/workspace")

const { values } = parseArgs({
  args: Bun.argv.slice(2),
  strict: true,
  options: {
    port: { type: "string" },
    open: { type: "boolean", default: true },
    "no-open": { type: "boolean" },
    watch: { type: "boolean" },
    export: { type: "string" },
    stills: { type: "string" },
    at: { type: "string" },
    sample: { type: "boolean" },
    fps: { type: "string" },
    html: { type: "string" },
    tier: { type: "string" },
    from: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
})
if (values.help) {
  console.error(readFileSync(import.meta.path, "utf8").split("\n").slice(2, 16).map((l) => l.replace(/^ \* ?/, "")).join("\n"))
  process.exit(0)
}
const say = (line: string) => console.error(`matrix: ${line}`)
const fail = (line: string): never => {
  say(line)
  process.exit(1)
}
const outPath = (p: string) => (isAbsolute(p) ? p : resolve(process.cwd(), p))
const TIERS = ["plan", "life", "boot", "live"]
let tier = values.tier ?? "plan"
if (!TIERS.includes(tier)) fail(`--tier is ${TIERS.map((t) => `"${t}"`).join(" or ")}, not ${JSON.stringify(tier)}`)

// ---------------------------------------------------------------- the marks

const assetBundle = (): AssetBundle => {
  const icons = JSON.parse(readFileSync(join(WORKSPACE, "icons.json"), "utf8")) as Record<string, string>
  const files: Record<string, string> = { ...icons }
  for (const name of readdirSync(join(WORKSPACE, "marks"))) {
    files[`marks/${name}`] = `data:image/png;base64,${readFileSync(join(WORKSPACE, "marks", name)).toString("base64")}`
  }
  const lucide = (name: string) => {
    const path = join(ROOT, "node_modules/lucide-static/icons", `${name}.svg`)
    if (existsSync(path)) files[`icons/${name}.svg`] = readFileSync(path, "utf8")
  }
  lucide("link-2")
  const all: Record<string, MarkInfo> = {}
  for (const [key, m] of Object.entries(marks)) all[key] = { name: m.name, asset: m.asset, ...(m.mono ? { mono: true } : {}), ...(m.lightBackground ? { lightBackground: true } : {}) }
  // Plugins whose id has no mark of its own.
  all["t3-link"] = { name: "T3 link", asset: "icons/link-2.svg", mono: true }
  all["egress-allow"] = { name: "Egress allowlist", asset: "icons/lock-keyhole.svg", mono: true }
  all["codex-app"] ??= all.codex_app!
  all["tailscale-ssh"] ??= { ...all.tailscale!, name: "Tailscale SSH" }
  return { marks: all, files }
}

const MONO_FONT = ["/System/Library/Fonts/SFNSMono.ttf", "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf"].find((p) => existsSync(p))

// ---------------------------------------------------------------- runs

const encoder = new TextEncoder()
const clients = new Set<ReadableStreamDefaultController<Uint8Array>>()
const broadcast = (data: unknown) => {
  const chunk = encoder.encode(`data: ${JSON.stringify(data)}\n\n`)
  for (const c of clients) {
    try {
      c.enqueue(chunk)
    } catch {
      clients.delete(c)
    }
  }
}
let status = values.watch ? "watching src/ and test/matrix/" : ""
const setStatus = (text: string) => {
  status = text
  broadcast({ type: "status", text })
}

let last: MatrixEvent[] | undefined
let running: Subprocess<"ignore", "pipe", "pipe"> | undefined
let again = false

async function* lines(stream: ReadableStream<Uint8Array>) {
  const decoder = new TextDecoder()
  let buffer = ""
  for await (const chunk of stream) {
    buffer += decoder.decode(chunk, { stream: true })
    let at: number
    while ((at = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, at)
      buffer = buffer.slice(at + 1)
      if (line.trim()) yield line
    }
  }
  if (buffer.trim()) yield buffer
}

const run = async (): Promise<void> => {
  if (running) {
    again = true
    return
  }
  const events: MatrixEvent[] = []
  const proc = Bun.spawn(["bun", "test/matrix/run.ts", "--tier", tier, "--events"], { cwd: ROOT, stdin: "ignore", stdout: "pipe", stderr: "pipe" })
  running = proc
  setStatus("running")
  const errText = new Response(proc.stderr).text()
  for await (const line of lines(proc.stdout)) {
    try {
      const event = JSON.parse(line) as MatrixEvent
      events.push(event)
      broadcast(event)
    } catch {
      // A line that is not an event is someone's print: not ours to show.
    }
  }
  await proc.exited
  running = undefined
  const end = events.find((e): e is Extract<MatrixEvent, { type: "end" }> => e.type === "end")
  if (end) {
    last = events
    setStatus(`${values.watch ? "watching  ·  " : ""}${end.failed ? `${end.failed} failed` : "all passed"}`)
  } else {
    const tail = (await errText).trim().split("\n").slice(-3).join(" ")
    setStatus(`the run broke: ${tail || `exit ${proc.exitCode}`}`)
    say(`the run broke:\n${await errText}`)
  }
  if (again) {
    again = false
    await run()
  }
}

const sampleOfLast = async () => {
  const { modelOf } = await import("./view/model.ts")
  const { sampleEvents } = await import("./view/sample.ts")
  return last ? sampleEvents(modelOf(last)) : undefined
}

// ---------------------------------------------------------------- exports

interface Job {
  readonly id: string
  readonly kind: "video" | "stills"
  readonly out: string
  readonly ffmpeg?: Subprocess<"pipe", "ignore", "pipe">
  frames: number
}
const jobs = new Map<string, Job>()
let finished: ((job: Job) => void) | undefined
let failed: ((why: string) => void) | undefined

/** The H.264 encoder this machine's ffmpeg has: only a video export needs one. */
const H264 = (() => {
  const ffmpeg = Bun.which("ffmpeg")
  if (!ffmpeg) return undefined
  const probe = Bun.spawnSync([ffmpeg, "-hide_banner", "-encoders"], { stdout: "pipe", stderr: "ignore" })
  if (probe.exitCode !== 0) return undefined
  const text = probe.stdout.toString()
  if (text.includes("libx264")) return ["-c:v", "libx264", "-preset", "slow", "-tune", "animation", "-crf", "12", "-pix_fmt", "yuv420p"]
  if (text.includes("h264_videotoolbox")) return ["-c:v", "h264_videotoolbox", "-b:v", "24M", "-pix_fmt", "yuv420p"]
  return undefined
})()

const startJob = (body: { kind?: string; fps?: number; sample?: boolean; out?: string }): Job => {
  const id = crypto.randomUUID().slice(0, 8)
  const kind = body.kind === "stills" ? "stills" : "video"
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)
  if (kind === "stills") {
    const out = body.out ? outPath(body.out) : mkdtempSync(join(tmpdir(), "sbx-matrix-stills-"))
    Bun.spawnSync(["mkdir", "-p", out])
    const job: Job = { id, kind, out, frames: 0 }
    jobs.set(id, job)
    return job
  }
  if (!H264) throw new Error("exporting a video needs ffmpeg with an H.264 encoder (brew install ffmpeg)")
  const out = body.out ? outPath(body.out) : join(tmpdir(), `sbx-matrix-${body.sample ? "sample" : tier}-${stamp}.mp4`)
  const fps = String(body.fps ?? 60)
  const ffmpeg = Bun.spawn(["ffmpeg", "-loglevel", "error", "-y", "-f", "image2pipe", "-framerate", fps, "-c:v", "png", "-i", "-", ...H264, "-r", fps, "-movflags", "+faststart", out], {
    stdin: "pipe",
    stdout: "ignore",
    stderr: "pipe",
  })
  const job: Job = { id, kind, out, ffmpeg, frames: 0 }
  jobs.set(id, job)
  return job
}

const exportRoute = async (req: Request, url: URL): Promise<Response> => {
  const parts = url.pathname.split("/").filter(Boolean)
  if (parts.length === 1 && req.method === "POST") {
    try {
      const job = startJob((await req.json()) as Record<string, never>)
      return Response.json({ id: job.id })
    } catch (error) {
      return new Response((error as Error).message, { status: 500 })
    }
  }
  if (parts[1] === "failed") {
    failed?.(await req.text())
    return new Response("ok")
  }
  const job = jobs.get(parts[1] ?? "")
  if (!job) return new Response("no such export", { status: 404 })
  if (parts[2] === "file") {
    return new Response(Bun.file(job.out), { headers: { "content-disposition": `attachment; filename="${job.out.split("/").pop()}"` } })
  }
  if (parts[2] === "end" && req.method === "POST") {
    if (job.ffmpeg) {
      await job.ffmpeg.stdin.end()
      const code = await job.ffmpeg.exited
      if (code !== 0) return new Response(`ffmpeg exited ${code}: ${await new Response(job.ffmpeg.stderr).text()}`, { status: 500 })
    }
    finished?.(job)
    return Response.json({ file: job.out, frames: job.frames })
  }
  if (req.method === "PUT") {
    const bytes = new Uint8Array(await req.arrayBuffer())
    if (job.ffmpeg) {
      job.ffmpeg.stdin.write(bytes)
      await job.ffmpeg.stdin.flush()
    } else writeFileSync(join(job.out, `frame-${String(Number(parts[2])).padStart(4, "0")}.png`), bytes)
    job.frames++
    return new Response("ok")
  }
  return new Response("not found", { status: 404 })
}

// ---------------------------------------------------------------- the server

const exporting = values.export !== undefined || values.stills !== undefined
const server = Bun.serve({
  port: values.port ? Number(values.port) : exporting || values.html ? 0 : 4477,
  hostname: "127.0.0.1",
  development: !exporting && !values.html,
  idleTimeout: 0,
  routes: { "/": page },
  fetch: async (req) => {
    const url = new URL(req.url)
    switch (url.pathname) {
      case "/assets.json":
        return Response.json(assetBundle())
      case "/fonts/inter.woff2":
        return new Response(Bun.file(join(WORKSPACE, "inter.woff2")))
      case "/fonts/mono":
        return MONO_FONT ? new Response(Bun.file(MONO_FONT)) : new Response("no mono font here", { status: 404 })
      case "/last":
        return last ? Response.json(last) : new Response("no run yet", { status: 404 })
      case "/sample": {
        const sample = await sampleOfLast()
        return sample ? Response.json(sample) : new Response("no run yet", { status: 404 })
      }
      case "/run":
        if (req.method !== "POST") return new Response("POST it", { status: 405 })
        if (url.searchParams.has("tier")) {
          const asked = url.searchParams.get("tier")!
          if (!TIERS.includes(asked)) return new Response(`tier is ${TIERS.join(" or ")}`, { status: 400 })
          tier = asked
        }
        void run()
        return new Response("running", { status: 202 })
      case "/events": {
        let mine: ReadableStreamDefaultController<Uint8Array>
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            mine = controller
            clients.add(controller)
            if (status) controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: "status", text: status })}\n\n`))
          },
          cancel() {
            clients.delete(mine)
          },
        })
        return new Response(stream, { headers: { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" } })
      }
    }
    if (url.pathname.startsWith("/export")) return exportRoute(req, url)
    return new Response("not found", { status: 404 })
  },
})
setInterval(() => broadcast({ type: "status", text: status }), 15_000).unref?.()

// ---------------------------------------------------------------- what to do

const chrome = (): string => {
  const found = [
    process.env.CHROME,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    Bun.which("google-chrome"),
    Bun.which("chromium"),
    Bun.which("chromium-browser"),
  ].find((p) => p && existsSync(p))
  return found ?? fail("exporting needs Chrome or Chromium: set CHROME to its path")
}

const headless = async (query: string, timeoutMs = 300_000): Promise<Job> => {
  const profile = mkdtempSync(join(tmpdir(), "sbx-matrix-chrome-"))
  const url = `http://127.0.0.1:${server.port}/?${query}`
  const browser = Bun.spawn(
    [chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--mute-audio", "--no-first-run", "--no-default-browser-check", "--force-device-scale-factor=1", `--user-data-dir=${profile}`, "--window-size=1920,1080", url],
    { stdout: "ignore", stderr: "ignore" },
  )
  try {
    return await new Promise<Job>((resolveJob, rejectJob) => {
      finished = resolveJob
      failed = (why) => rejectJob(new Error(why))
      setTimeout(() => rejectJob(new Error(`no export after ${timeoutMs / 1000} s`)), timeoutMs)
    })
  } finally {
    browser.kill()
    await browser.exited
    rmSync(profile, { recursive: true, force: true })
  }
}

const standalone = async (file: string) => {
  const built = await Bun.build({ entrypoints: [join(import.meta.dir, "view/app.ts")], target: "browser", minify: true })
  if (!built.success) fail(`could not build the page: ${built.logs.join("\n")}`)
  const js = (await built.outputs[0]!.text()).replaceAll("</script", "<\\/script")
  const data = JSON.stringify({ assets: assetBundle(), plan: last }).replaceAll("</", "<\\/")
  const inter = `data:font/woff2;base64,${readFileSync(join(WORKSPACE, "inter.woff2")).toString("base64")}`
  const html = readFileSync(join(import.meta.dir, "view/index.html"), "utf8")
    .replace('url("/fonts/inter.woff2")', `url("${inter}")`)
    .replace(/@font-face \{\s*font-family: "Matrix Mono";[^}]*\}/, "")
    .replace('<script type="module" src="./app.ts"></script>', `<script>window.__MATRIX__=${data}</script>\n    <script type="module">${js}</script>`)
  writeFileSync(file, html)
}

/** A recorded run: its events, a line of JSON each. */
const recorded = (file: string): MatrixEvent[] => {
  if (!existsSync(file)) fail(`no file ${file}`)
  const events = readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as MatrixEvent)
  if (!events.some((e) => e.type === "begin") || !events.some((e) => e.type === "end")) fail(`${file} is not a whole run (run.ts --events): it needs its begin and its end`)
  return events
}
if (values.from) last = recorded(outPath(values.from))

if (exporting || values.html) {
  if (!values.from) await run()
  if (!last) fail("the matrix did not run; see above")
  if (values.html) {
    await standalone(outPath(values.html))
    say(`wrote ${outPath(values.html)}`)
  }
  if (values.export !== undefined) {
    const out = outPath(values.export)
    say(`drawing the film of ${values.sample ? "the sample" : "this run"}…`)
    const job = await headless(new URLSearchParams({ export: "video", fps: values.fps ?? "60", ...(values.sample ? { data: "sample" } : {}), out }).toString())
    say(`wrote ${job.out} (${job.frames} frames)`)
  }
  if (values.stills !== undefined) {
    const job = await headless(new URLSearchParams({ export: "stills", at: values.at ?? "1", ...(values.sample ? { data: "sample" } : {}), out: outPath(values.stills) }).toString())
    say(`wrote ${job.frames} frames to ${job.out}`)
  }
  server.stop(true)
  process.exit(0)
}

const url = `http://localhost:${server.port}`
say(`the plugin matrix at ${url}`)
if (!values.from) void run()
if (values.watch) {
  let timer: ReturnType<typeof setTimeout> | undefined
  const soon = (path: string | null) => {
    if (path && (path.includes("view/") || path.includes("node_modules"))) return
    clearTimeout(timer)
    timer = setTimeout(() => void run(), 300)
  }
  watch(join(ROOT, "src"), { recursive: true }, (_e, path) => soon(path))
  watch(join(ROOT, "test/matrix"), { recursive: true }, (_e, path) => soon(path))
}
if (values.open && !values["no-open"]) Bun.spawn([process.platform === "darwin" ? "open" : "xdg-open", url], { stdout: "ignore", stderr: "ignore" })
