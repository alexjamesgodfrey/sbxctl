/** `sbx tui`: the terminal, wired to the app. Resolves when the person quits. */
import { createCliRenderer } from "@opentui/core"
import { createTui } from "./app.ts"
import { check, inspect, loadProfiles, loadSandboxes, run, stopRunning } from "./live.ts"

/** The local state is one SQLite file: cheap enough to read this often. */
const REREAD_MS = 4_000

export const runTui = async (): Promise<void> => {
  const renderer = await createCliRenderer({ exitOnCtrlC: false, targetFps: 30, useMouse: false })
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
  renderer.destroy()
}
