/** `sbx tui`: the terminal, wired to the app. Resolves when the person quits. */
import { createCliRenderer } from "@opentui/core"
import { createTui } from "./app.ts"
import { check, inspect, loadProfiles, loadSandboxes, run, stopRunning } from "./live.ts"

/** The local state is one SQLite file: cheap enough to read this often. */
const REREAD_MS = 4_000

export const runTui = async (): Promise<void> => {
  const renderer = await createCliRenderer({ exitOnCtrlC: false, targetFps: 30, useMouse: false })
  // A failure while the TUI has the screen would be printed onto it, and wiped with it on exit:
  // the terminal is given back first, so the error that follows is seen.
  let restored = false
  const restore = () => {
    if (restored) return
    restored = true
    try {
      renderer.destroy()
    } catch {
      // Already gone.
    }
  }
  const crash = (error: unknown) => {
    restore()
    process.stderr.write(`sbx tui: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`)
    process.exit(1)
  }
  process.on("uncaughtException", crash)
  process.on("unhandledRejection", crash)
  try {
    let quit = () => {}
    const quitting = new Promise<void>((resolve) => {
      quit = resolve
    })
    const app = createTui(renderer, { loadSandboxes, loadProfiles, check, run, inspect, now: () => Date.now() }, { onQuit: quit })
    renderer.keyInput.on("keypress", (key) => void app.press(key))
    renderer.keyInput.on("paste", (event) => app.paste(new TextDecoder().decode(event.bytes)))
    renderer.on("resize", () => app.draw())
    // Also what moves the relative times on ("2h ago").
    const rereading = setInterval(() => void app.reread(), REREAD_MS)
    await app.refresh()
    await quitting
    clearInterval(rereading)
    stopRunning()
    app.dispose()
  } finally {
    restore()
  }
}
