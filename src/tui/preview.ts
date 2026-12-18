/**
 * The TUI's screens as text, from fixtures: `bun src/tui/preview.ts [SCENARIO...] [--width N]
 * [--height N]`. Each scenario is a list of keys pressed on a made-up setup; the tests drive the
 * app the same way. No real sandbox is read or touched.
 */
import { parseArgs } from "node:util"
import { createTestRenderer } from "@opentui/core/testing"
import type { Sandbox } from "../core/state.ts"
import { createTui, type TuiApp, type TuiDeps } from "./app.ts"
import { liveDetails, NOW, profiles, sandboxes, scripted } from "./fixtures.ts"
import type { LiveDetails, Profiles, Theme } from "./state.ts"

/**
 * A key by name ("down", "ctrl+c"); text typed a letter at a time; a wait for what was started to
 * end; or the local state changing under the app (another terminal ran `sbx`), which then reads
 * it again.
 */
type Step = string | { type: string } | { wait: "work" } | { change: (world: World) => void }

export interface Scenario {
  name: string
  about: string
  keys: Step[]
  /** The first read never ends. */
  loading?: boolean
  /** An action prints what it has and never ends. */
  hang?: boolean
  /** What reading a sandbox gives; an Error is a read that fails. */
  live?: LiveDetails | Error
  theme?: Theme
  /** Frames of animation to let pass before the picture is taken. */
  frames?: number
}

/** Keys from the home screen to each sandbox: the cursor starts on api, and the list reads api, render, web (work), then blog, notes (personal). */
export const ON = { api: [], render: ["down"], web: ["down", "down"], blog: ["down", "down", "down"], notes: ["down", "down", "down", "down"] } satisfies Record<string, Step[]>

export const SCENARIOS: Scenario[] = [
  { name: "loading", about: "Opening, before the first read is back", keys: [], loading: true, frames: 12 },
  { name: "sandboxes", about: "Home: every sandbox by profile, and the one under the cursor", keys: [] },
  { name: "asleep", about: "The cursor on a sleeping sandbox: other details, other actions", keys: ON.web },
  { name: "filter", about: "Typing a filter narrows the list", keys: ["/", { type: "blg" }] },
  { name: "sandbox", about: "A sandbox opened: its details and its actions under the cursor", keys: ["return"] },
  { name: "live", about: "Live details, read on request", keys: ["i", { wait: "work" }] },
  { name: "confirm-wake", about: "Waking shows its command and waits for y", keys: [...ON.web, "w"] },
  { name: "confirm-remove", about: "Removing asks Yes or No, in the warning colour", keys: [...ON.blog, "x"] },
  { name: "new-name", about: "A new sandbox: first its name", keys: ["n", { type: "billing" }] },
  { name: "new-profile", about: "Then its profile, the default one chosen", keys: ["n", { type: "billing" }, "return"] },
  { name: "new-repo", about: "Then the repo, starting from the profile's own", keys: ["n", { type: "billing" }, "return", "return"] },
  {
    name: "new-confirm",
    about: "And the command it comes to",
    keys: ["n", { type: "billing" }, "return", "return", "return", { type: "payments" }, "return", "return"],
  },
  { name: "running", about: "An action under way, its output streaming in", keys: [...ON.web, "w", "y"], hang: true, frames: 5 },
  { name: "run-ok", about: "The action finished; the list behind it has been read again", keys: [...ON.web, "w", "y", { wait: "work" }] },
  { name: "run-refused", about: "sbx refused to remove it and said how to insist", keys: [...ON.blog, "x", { type: "blog" }, "return", { wait: "work" }] },
  {
    name: "confirm-force",
    about: "Insisting asks again, in full",
    keys: [...ON.blog, "x", { type: "blog" }, "return", { wait: "work" }, "f"],
  },
  { name: "logs", about: "Output longer than the screen, scrolled back", keys: ["l", { wait: "work" }, "pageup"] },
  { name: "profiles", about: "The profiles, one of them not resolving", keys: ["tab"] },
  { name: "profile-broken", about: "The profile that does not resolve, with why", keys: ["tab", "down", "down"] },
  { name: "doctor", about: "A profile's doctor finding something to fix", keys: ["tab", "d", { wait: "work" }] },
  { name: "profile-new", about: "A new profile: first where its sandboxes run, the first provider chosen", keys: ["tab", "N"] },
  { name: "profile-new-plugins", about: "Then its plugins, the agents in a terminal and sleep checked", keys: ["tab", "N", "return", { type: "dev" }, "return", "return", "return", { type: "acme/dev" }, "return"] },
  { name: "profile-new-confirm", about: "And the command it comes to, T3 checked as well", keys: ["tab", "N", "return", { type: "dev" }, "return", "return", "return", { type: "acme/dev" }, "return", "down", "down", "down", "down", "down", "space", "return"] },
  { name: "help", about: "The keys", keys: ["?"] },
  { name: "light", about: "Home in a light terminal", keys: [], theme: "light" },
]

export interface World {
  sandboxes: Sandbox[]
  profiles: Profiles
  now: number
}

export const fixtureWorld = (): World => ({ sandboxes: sandboxes(), profiles: profiles(), now: NOW })

/** What a command would have done to the local state, so that reading it again shows it. */
const apply = (world: World, [verb, ...rest]: string[]) => {
  const name = rest.find((arg) => !arg.startsWith("-"))
  const at = world.sandboxes.findIndex((sandbox) => sandbox.name === name)
  const sandbox = world.sandboxes[at]
  const seconds = world.now / 1000
  if (verb === "up" && sandbox) world.sandboxes[at] = { ...sandbox, status: "awake", instanceId: "sb-01FIXTURE0SANDBOX000000002", wokeAt: seconds }
  if (verb === "up" && !sandbox && name) {
    world.sandboxes.push({ ...sandboxes()[0]!, name, profile: rest[rest.indexOf("-p") + 1] ?? "work", wokeAt: seconds, createdAt: seconds })
    world.sandboxes.sort((a, b) => a.name.localeCompare(b.name))
  }
  if (verb === "sleep" && sandbox) world.sandboxes[at] = { ...sandbox, status: "asleep", instanceId: null, sleptAt: seconds }
  if (verb === "rm" && sandbox && rest.includes("--force")) world.sandboxes.splice(at, 1)
}

const KEY_SEQUENCES: Record<string, string> = { return: "\r", escape: "\x1b", tab: "\t", space: " " }

/** Press the scenario's keys and take the picture. `failing` stands in for parts of the fake setup, to break them. */
export const renderScenario = async (scenario: Scenario, width: number, height: number, world: World = fixtureWorld(), failing: Partial<TuiDeps> = {}) => {
  const setup = await createTestRenderer({ width, height })
  const ran: string[][] = []
  const inspected: string[] = []
  let quits = 0
  let app: TuiApp | undefined
  try {
    app = createTui(
      setup.renderer,
      {
        loadSandboxes: () => (scenario.loading ? new Promise(() => {}) : Promise.resolve(structuredClone(world.sandboxes))),
        loadProfiles: () => Promise.resolve(structuredClone(world.profiles)),
        run: async (command, onLine) => {
          ran.push(command)
          const { lines, code } = scripted(command)
          for (const text of scenario.hang ? lines.slice(0, 2) : lines) onLine(text)
          if (scenario.hang) return new Promise<number>(() => {})
          if (code === 0) apply(world, command)
          return code
        },
        inspect: async (name) => {
          inspected.push(name)
          const live = scenario.live ?? liveDetails()
          if (live instanceof Error) throw live
          return live
        },
        now: () => world.now,
        ...failing,
      },
      { animate: false, onQuit: () => quits++ },
    )
    if (scenario.theme) app.state.theme = scenario.theme
    if (scenario.loading) void app.refresh()
    else await app.refresh()
    for (const step of scenario.keys) {
      if (typeof step === "string" && step.startsWith("ctrl+")) await app.press({ name: step.slice(5), ctrl: true, sequence: "" })
      else if (typeof step === "string") await app.press({ name: step, sequence: KEY_SEQUENCES[step] })
      else if ("type" in step) for (const letter of step.type) await app.press({ name: letter, sequence: letter })
      else if ("change" in step) {
        step.change(world)
        await app.reread()
      } else await app.settled()
    }
    await new Promise((resolve) => setTimeout(resolve, 0))
    app.tick(scenario.frames ?? 0)
    await setup.renderOnce()
    await setup.renderOnce()
    const logs = setup.renderer.console.getCachedLogs().trim()
    return { text: setup.captureCharFrame(), app, logs, ran, inspected, quits }
  } finally {
    app?.dispose()
    await setup.dispose()
  }
}

if (import.meta.main) {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    options: { width: { type: "string", default: "120" }, height: { type: "string", default: "34" } },
  })
  const chosen = positionals.length ? SCENARIOS.filter((scenario) => positionals.includes(scenario.name)) : SCENARIOS
  if (chosen.length === 0) {
    console.error(`no such scenario; choose from: ${SCENARIOS.map((scenario) => scenario.name).join(", ")}`)
    process.exit(2)
  }
  for (const scenario of chosen) {
    const { text } = await renderScenario(scenario, Number(values.width), Number(values.height))
    console.log(`── ${scenario.name}: ${scenario.about}\n${text}`)
  }
  process.exit(0)
}
