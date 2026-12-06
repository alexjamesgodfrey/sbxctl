/**
 * The TUI itself: one state object, redrawn whole after anything changes it. Everything outside
 * comes in as `deps` (the sandboxes, the profiles, running a command, reading a sandbox, the
 * clock), so the same app runs against the real CLI (live.ts) and against fakes in tests.
 */
import type { CliRenderer } from "@opentui/core"
import type { Sandbox } from "../core/state.ts"
import {
  appendOutput,
  type Effect,
  handleKey,
  initialState,
  type Key,
  type LiveDetails,
  loaded,
  pasteText,
  type Profiles,
  refused,
  type RunState,
  select,
  type Theme,
  type TuiState,
} from "./state.ts"
import { boundScroll, view } from "./view.ts"

export interface TuiDeps {
  /** Every sandbox in the local state. Cheap: it is read again every few seconds. */
  loadSandboxes(): Promise<Sandbox[]>
  loadProfiles(): Promise<Profiles>
  /** Ask the providers which awake sandboxes went to sleep by themselves, and record that. Slow:
   * only on a refresh, after which the sandboxes are read again. */
  check?(): Promise<void>
  /** Run the CLI with these arguments, calling `onLine` for each line it prints; resolves to its exit code. */
  run(command: string[], onLine: (line: string) => void): Promise<number>
  /** What runs in an awake sandbox. One command run inside it, so only ever on request. */
  inspect(name: string): Promise<LiveDetails>
  now(): number
}

export interface TuiApp {
  state: TuiState
  draw(): void
  /** Read the configuration and the sandboxes again, and show that it is being done. */
  refresh(): Promise<void>
  /** Read the sandboxes again, quietly. */
  reread(): Promise<void>
  press(key: Pressed): Promise<void>
  paste(text: string): void
  /** Resolves once the action and the reads under way are done. */
  settled(): Promise<void>
  tick(frames?: number): void
  dispose(): void
}

/** A key as the terminal reports it; only its name is always there. */
export interface Pressed {
  name: string
  sequence?: string
  ctrl?: boolean
  meta?: boolean
  option?: boolean
  super?: boolean
  hyper?: boolean
}

const FRAME_MS = 80

const said = (error: unknown) =>
  (error instanceof Error ? error.message : String(error)).split("\n").find((text) => text.trim()) ?? "unknown error"

export const createTui = (renderer: CliRenderer, deps: TuiDeps, options: { onQuit?: () => void; animate?: boolean } = {}): TuiApp => {
  const state = initialState(deps.now())
  state.theme = renderer.themeMode ?? "dark"
  const onTheme = (theme: Theme) => {
    state.theme = theme
    draw()
  }
  renderer.on("theme_mode", onTheme)
  let work: Promise<unknown> = Promise.resolve()
  const track = (task: Promise<unknown>) => {
    work = Promise.all([work, task])
  }
  let pending: ReturnType<typeof setTimeout> | undefined
  let animation: ReturnType<typeof setInterval> | undefined
  let disposed = false
  const moving = () =>
    state.loading || state.run?.status === "running" || Object.values(state.live).some((live) => live.status === "reading")

  const draw = () => {
    if (disposed) return
    state.now = deps.now()
    boundScroll(state, renderer.width, renderer.height)
    for (const child of renderer.root.getChildren()) {
      renderer.root.remove(child)
      child.destroyRecursively()
    }
    renderer.root.add(view(state, renderer.width, renderer.height))
    renderer.requestRender()
  }

  const tick = (frames = 1) => {
    state.frame += frames
    draw()
  }

  /** Spinners turn only while something is under way; an idle screen is not redrawn. */
  const animate = () => {
    if (options.animate === false || animation || disposed) return
    animation = setInterval(() => {
      if (!moving()) {
        clearInterval(animation)
        animation = undefined
        return
      }
      tick()
    }, FRAME_MS)
  }

  /** Output can arrive faster than it is worth drawing. */
  const drawSoon = () => {
    if (pending || disposed) return
    pending = setTimeout(() => {
      pending = undefined
      draw()
    }, 50)
  }

  const refresh = async () => {
    state.loading = true
    animate()
    draw()
    const [sandboxes, profiles] = await Promise.allSettled([deps.loadSandboxes(), deps.loadProfiles()])
    state.loading = false
    state.unread = {
      sandboxes: sandboxes.status === "rejected" ? `Could not read the sandboxes: ${said(sandboxes.reason)}` : null,
      profiles: profiles.status === "rejected" ? `Could not read the configuration: ${said(profiles.reason)}` : null,
    }
    if (sandboxes.status === "fulfilled") loaded(state, sandboxes.value, profiles.status === "fulfilled" ? profiles.value : undefined)
    draw()
    if (deps.check) track(deps.check().then(reread, () => {}))
  }

  const reread = async () => {
    try {
      loaded(state, await deps.loadSandboxes())
    } catch {
      // The state is busy for a moment, or gone: the list stays as it was until a read works.
      return
    }
    draw()
  }

  const execute = ({ action, answers }: Extract<Effect, { kind: "run" }>) => {
    const run: RunState = {
      action,
      command: action.command(answers),
      lines: [],
      back: 0,
      status: "running",
      startedAt: deps.now(),
    }
    state.run = run
    state.screen = { name: "run", back: state.screen.name === "run" ? state.screen.back : state.screen }
    animate()
    track((async () => {
      let code: number
      try {
        code = await deps.run(run.command, (text) => {
          appendOutput(run, text)
          drawSoon()
        })
      } catch (error) {
        run.lines.push(`could not start: ${said(error)}`)
        code = 127
      }
      run.exitCode = code
      run.endedAt = deps.now()
      run.status = code === 0 ? "ok" : "failed"
      if (code !== 0) run.forced = refused(action, run.lines)
      draw()
      await refresh()
      const created = action.creates?.(answers)
      if (created) select(state, created)
      const profile = code === 0 ? action.createsProfile?.(answers) : undefined
      if (profile && state.profiles?.profiles.some((p) => p.name === profile)) state.selected.profile = profile
      draw()
    })())
  }

  const read = (sandbox: string) => {
    state.live[sandbox] = { status: "reading", since: deps.now() }
    animate()
    const reading = deps.inspect(sandbox).then(
      (details) => {
        state.live[sandbox] = { status: "read", at: deps.now(), details }
      },
      (error) => {
        state.live[sandbox] = { status: "failed", at: deps.now(), error: said(error) }
      },
    )
    track(reading.then(draw))
  }

  const press = async (raw: Pressed) => {
    const key: Key = {
      name: raw.name,
      sequence: raw.sequence ?? (raw.name.length === 1 ? raw.name : ""),
      ctrl: raw.ctrl ?? false,
      meta: Boolean(raw.meta || raw.option || raw.super || raw.hyper),
    }
    const effect = handleKey(state, key)
    if (effect.kind === "quit") {
      options.onQuit?.()
      return
    }
    if (effect.kind === "refresh") {
      await refresh()
      return
    }
    if (effect.kind === "run") execute(effect)
    if (effect.kind === "inspect") read(effect.sandbox)
    draw()
  }

  return {
    state,
    draw,
    refresh,
    reread,
    press,
    paste: (text: string) => {
      pasteText(state, text)
      draw()
    },
    settled: () => work.then(() => {}),
    tick,
    dispose: () => {
      disposed = true
      renderer.off("theme_mode", onTheme)
      clearTimeout(pending)
      clearInterval(animation)
    },
  }
}
