/**
 * Everything the TUI shows, as one object, and `handleKey`: what a key changes in it. Nothing
 * here touches the terminal, the clock or a process. A key that needs the outside world returns
 * an effect (quit, read again, run a command, read a sandbox) for app.ts to carry out.
 */
import type { LiveDetails } from "../core/inspect.ts"
import type { ProfileInfo, Profiles } from "../core/report.ts"
import type { Sandbox } from "../core/state.ts"
import { tagsOf } from "../core/tags.ts"
import { type Action, type Ask, choicesOf, newProfile, newSandbox, profileActions, sandboxActions } from "./actions.ts"
import { matches } from "./fuzzy.ts"

// ---------------------------------------------------------------- what is shown

export type Theme = "dark" | "light"

export type { Container, LiveDetails, Thread } from "../core/inspect.ts"
export type { ProfileInfo, Profiles, ResolvedProfile } from "../core/report.ts"

/** Live details are read only when asked for: each read is a command run in the sandbox. */
export type Live =
  | { status: "reading"; since: number }
  | { status: "read"; at: number; details: LiveDetails }
  | { status: "failed"; at: number; error: string }

export interface RunState {
  action: Action
  command: string[]
  lines: string[]
  /** Output lines scrolled back from the end; 0 follows it. */
  back: number
  status: "running" | "ok" | "failed"
  startedAt: number
  endedAt?: number
  exitCode?: number
  /** Set when the CLI refused and said how to insist: the action that does. */
  forced?: Action
}

export type Screen =
  | { name: "sandboxes" }
  | { name: "sandbox"; sandbox: string }
  | { name: "profiles" }
  | { name: "profile"; profile: string }
  | { name: "run"; back: Screen }
  /** `top`: the first row shown, where the terminal is too short for all of it. */
  | { name: "help"; back: Screen; top: number }

/** A line of text being typed. */
export interface Field {
  buffer: string
  caret: number
}

/** A prompt over the screen: an action's questions in turn, then its confirmation. */
export interface Modal extends Field {
  kind: "ask" | "confirm"
  action: Action
  answers: string[]
  /** The option under the cursor, where there are options. */
  pick: number
  /** Where several options are taken: the values checked so far. */
  checked?: string[]
  error?: string
}

export interface TuiState {
  screen: Screen
  /** null until the first read. */
  sandboxes: Sandbox[] | null
  profiles: Profiles | null
  /** A read the person asked for is under way (the quiet re-reads don't count). */
  loading: boolean
  /** Why the last read of each failed, where it did. */
  unread: { sandboxes: string | null; profiles: string | null }
  /** By name, not position: a re-read that adds or drops rows leaves the cursor where it was. */
  selected: { sandbox: string | null; profile: string | null }
  /** In an open sandbox's or profile's list of actions. */
  cursor: number
  filter: Field & { typing: boolean }
  live: Record<string, Live>
  run: RunState | null
  modal: Modal | null
  notice: string | null
  quitArmed: boolean
  theme: Theme
  frame: number
  now: number
}

export const initialState = (now: number): TuiState => ({
  screen: { name: "sandboxes" },
  sandboxes: null,
  profiles: null,
  loading: true,
  unread: { sandboxes: null, profiles: null },
  selected: { sandbox: null, profile: null },
  cursor: 0,
  filter: { buffer: "", caret: 0, typing: false },
  live: {},
  run: null,
  modal: null,
  notice: null,
  quitArmed: false,
  theme: "dark",
  frame: 0,
  now,
})

// ---------------------------------------------------------------- reading it

/** "owner/name" from a git URL. */
export const shortRepo = (repo: string) =>
  repo.replace(/\/+$/, "").replace(/\.git$/, "").split(/[/:]/).slice(-2).join("/")

export interface Group {
  profile: string
  /** undefined: the sandboxes' profile is no longer in the configuration. */
  info: ProfileInfo | undefined
  isDefault: boolean
  sandboxes: Sandbox[]
}

/** The sandboxes the filter lets through, by profile: the default first, then as configured. */
export const groups = (state: TuiState): Group[] => {
  const configured = state.profiles?.profiles ?? []
  const defaultProfile = state.profiles?.defaultProfile
  const shown = (state.sandboxes ?? []).filter((sandbox) =>
    matches(state.filter.buffer, [sandbox.name, sandbox.profile, sandbox.repo ? shortRepo(sandbox.repo) : "", ...Object.entries(tagsOf(sandbox.plugins.core?.tags)).map(([key, value]) => `${key}=${value}`)]),
  )
  const order = [...new Set([...configured.map((p) => p.name), ...shown.map((sandbox) => sandbox.profile)])].sort(
    (a, b) => Number(b === defaultProfile) - Number(a === defaultProfile),
  )
  return order
    .map((profile) => ({
      profile,
      info: configured.find((p) => p.name === profile),
      isDefault: profile === defaultProfile,
      sandboxes: shown.filter((sandbox) => sandbox.profile === profile),
    }))
    .filter((group) => group.sandboxes.length > 0)
}

/** The sandbox list in the order it is drawn. */
export const listed = (state: TuiState): Sandbox[] => groups(state).flatMap((group) => group.sandboxes)

/** The sandbox that keys act on: the open one, or the one under the cursor in the list. */
export const subject = (state: TuiState): Sandbox | undefined => {
  const screen = state.screen
  if (screen.name === "sandbox") return state.sandboxes?.find((sandbox) => sandbox.name === screen.sandbox)
  if (screen.name === "sandboxes") return listed(state).find((sandbox) => sandbox.name === state.selected.sandbox)
  return undefined
}

/** The same for profiles. */
export const subjectProfile = (state: TuiState): ProfileInfo | undefined => {
  const screen = state.screen
  const name = screen.name === "profile" ? screen.profile : screen.name === "profiles" ? state.selected.profile : null
  return state.profiles?.profiles.find((p) => p.name === name)
}

const creating = (state: TuiState): Action[] => {
  const create = state.profiles && newSandbox(state.profiles, (state.sandboxes ?? []).map((sandbox) => sandbox.name))
  return create ? [create] : []
}

const adding = (state: TuiState): Action => newProfile(state.profiles?.profiles.map((p) => p.name) ?? [])

/** A sandbox's actions, with its profile's plugins when that profile resolves. */
const actionsOf = (state: TuiState, sandbox: Sandbox) => {
  const profile = state.profiles?.profiles.find((p) => p.name === sandbox.profile)
  return sandboxActions(sandbox, profile && !("error" in profile) ? profile.plugins : undefined)
}

/** The actions listed under an open sandbox or profile, for the cursor. */
export const itemActions = (state: TuiState): Action[] => {
  const sandbox = state.screen.name === "sandbox" ? subject(state) : undefined
  const profile = state.screen.name === "profile" ? subjectProfile(state) : undefined
  return sandbox ? actionsOf(state, sandbox) : profile ? profileActions(profile) : []
}

/** Every action a single key starts on this screen. */
export const keyActions = (state: TuiState): Action[] => {
  switch (state.screen.name) {
    case "sandboxes":
    case "sandbox": {
      const sandbox = subject(state)
      const made = creating(state)
      // With no profile yet to make a sandbox in: the way to one.
      const first = !made.length && state.profiles && state.screen.name === "sandboxes" ? [adding(state)] : []
      return [...(sandbox ? actionsOf(state, sandbox) : []), ...made, ...first]
    }
    case "profiles":
    case "profile": {
      const profile = subjectProfile(state)
      return [...(profile ? profileActions(profile) : []), ...creating(state), ...(state.profiles ? [adding(state)] : [])]
    }
    case "run":
      return state.run?.forced ? [state.run.forced] : []
    case "help":
      return []
  }
}

export const currentAsk = (modal: Modal | null): Ask | undefined =>
  modal?.kind === "ask" ? modal.action.asks![modal.answers.length] : undefined

/** What the current question offers to pick from, if it is one that is picked. */
export const currentChoices = (modal: Modal | null) => choicesOf(currentAsk(modal), modal?.answers ?? [])

/**
 * Where a prompt is among its steps: the questions that are put, and the confirmation. A
 * question whose answer is given by the ones before it is not a step.
 */
export const stepOf = (modal: Modal): { at: number; of: number } => {
  const asks = modal.action.asks ?? []
  const put = asks.map((ask, i) => ask.given?.(modal.answers.slice(0, i)) === undefined)
  const before = put.slice(0, modal.answers.length).filter(Boolean).length
  return { at: before + 1, of: put.filter(Boolean).length + (modal.action.confirm.kind === "none" ? 0 : 1) }
}

// ---------------------------------------------------------------- keeping it consistent

const kept = (names: string[], wanted: string | null, at: number) =>
  wanted !== null && names.includes(wanted) ? wanted : (names[Math.min(Math.max(0, at), names.length - 1)] ?? null)

/** A screen about something that is gone gives way to the list it came from. */
const standing = (state: TuiState, screen: Screen): Screen => {
  switch (screen.name) {
    case "sandbox":
      return state.sandboxes?.some((sandbox) => sandbox.name === screen.sandbox) ? screen : { name: "sandboxes" }
    case "profile":
      return state.profiles?.profiles.some((p) => p.name === screen.profile) ? screen : { name: "profiles" }
    case "run":
    case "help":
      return { ...screen, back: standing(state, screen.back) }
    default:
      return screen
  }
}

/**
 * After the lists or the filter changed: the cursor stays on what it was on, or moves to the row
 * now at `at`, where that was; and nothing is shown about what no longer exists.
 */
const settle = (state: TuiState, at = 0) => {
  state.selected.sandbox = kept(listed(state).map((sandbox) => sandbox.name), state.selected.sandbox, at)
  const profiles = state.profiles?.profiles.map((p) => p.name) ?? []
  state.selected.profile = kept(profiles, state.selected.profile ?? state.profiles?.defaultProfile ?? null, 0)
  state.screen = standing(state, state.screen)
  state.cursor = Math.min(state.cursor, Math.max(0, itemActions(state).length - 1))
  // What ran in a sandbox says nothing about it once it sleeps.
  for (const name of Object.keys(state.live)) {
    if (!state.sandboxes?.some((sandbox) => sandbox.name === name && sandbox.status === "awake")) delete state.live[name]
  }
}

/** Take a fresh read of the sandboxes, and of the profiles when they were read too. */
export const loaded = (state: TuiState, sandboxes: Sandbox[], profiles?: Profiles) => {
  const at = listed(state).findIndex((sandbox) => sandbox.name === state.selected.sandbox)
  state.sandboxes = sandboxes
  state.unread.sandboxes = null
  if (profiles) state.profiles = profiles
  settle(state, at)
}

/** What could not be read, in words; the sandboxes first, as there is nothing to show without them. */
export const unreadText = (state: TuiState) => state.unread.sandboxes ?? state.unread.profiles

/** Put the cursor on a sandbox, where the list shows it. */
export const select = (state: TuiState, name: string) => {
  if (listed(state).some((sandbox) => sandbox.name === name)) state.selected.sandbox = name
}

export const appendOutput = (run: RunState, line: string) => {
  run.lines.push(line)
  // Scrolled back, the lines being read stay where they are.
  if (run.back > 0) run.back++
}

/** The CLI names the flag that overrides a refusal; only then is the forced action offered. */
export const refused = (action: Action, lines: string[]): Action | undefined =>
  action.forced && lines.some((line) => line.includes("rm --force")) ? action.forced : undefined

// ---------------------------------------------------------------- keys

export type Effect =
  | { kind: "none" }
  | { kind: "quit" }
  | { kind: "refresh" }
  | { kind: "run"; action: Action; answers: string[] }
  | { kind: "inspect"; sandbox: string }

export interface Key {
  name: string
  /** What the key types, for those that type something. */
  sequence: string
  ctrl: boolean
  /** Alt, meta, super or hyper is held. */
  meta: boolean
}

const NONE: Effect = { kind: "none" }

/** Line editing, as a shell does it. */
const edit = (field: Field, key: Key) => {
  const { buffer, caret } = field
  switch (key.ctrl ? `ctrl+${key.name}` : key.name) {
    case "left":
    case "ctrl+b":
      field.caret = Math.max(0, caret - 1)
      break
    case "right":
    case "ctrl+f":
      field.caret = Math.min(buffer.length, caret + 1)
      break
    case "home":
    case "ctrl+a":
      field.caret = 0
      break
    case "end":
    case "ctrl+e":
      field.caret = buffer.length
      break
    case "backspace":
    case "ctrl+h":
      if (caret > 0) {
        field.buffer = buffer.slice(0, caret - 1) + buffer.slice(caret)
        field.caret = caret - 1
      }
      break
    case "delete":
    case "ctrl+d":
      field.buffer = buffer.slice(0, caret) + buffer.slice(caret + 1)
      break
    case "ctrl+u":
      field.buffer = buffer.slice(caret)
      field.caret = 0
      break
    case "ctrl+k":
      field.buffer = buffer.slice(0, caret)
      break
    case "ctrl+w": {
      const start = buffer.slice(0, caret).replace(/\S+\s*$/, "").length
      field.buffer = buffer.slice(0, start) + buffer.slice(caret)
      field.caret = start
      break
    }
    default:
      if (key.sequence.length === 1 && key.sequence >= " " && !key.ctrl && !key.meta) insert(field, key.sequence)
  }
}

const insert = (field: Field, text: string) => {
  const clean = text.replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x1f\x7f]/g, "")
  field.buffer = field.buffer.slice(0, field.caret) + clean + field.buffer.slice(field.caret)
  field.caret += clean.length
}

/** Where typed text goes now, if anywhere. */
const typedInto = (state: TuiState): Field | null => {
  const modal = state.modal
  if (modal) return currentChoices(modal) || modal.kind === "confirm" ? null : modal
  return state.filter.typing ? state.filter : null
}

export const pasteText = (state: TuiState, text: string) => {
  const field = typedInto(state)
  if (!field) return
  insert(field, text)
  if (state.modal) state.modal.error = undefined
  else settle(state)
}

/** Open the current question: with the answer it had when coming back to it, else its own start. */
const begin = (modal: Modal, previous?: string) => {
  const ask = currentAsk(modal)!
  const choices = currentChoices(modal)
  modal.error = undefined
  modal.buffer = choices ? "" : (previous ?? ask.prefill?.(modal.answers) ?? "")
  modal.caret = modal.buffer.length
  const values = choices?.options.map((option) => option.value) ?? []
  modal.checked = choices?.checked ? (previous !== undefined ? previous.split(",").filter(Boolean) : [...choices.checked]) : undefined
  modal.pick = Math.max(0, values.indexOf(modal.checked ? choices!.selected : (previous ?? choices?.selected ?? "")))
}

/** Answer, without putting them, the questions that the answers so far leave nothing to ask about. */
const pass = (modal: Modal) => {
  const asks = modal.action.asks ?? []
  for (let given = asks[modal.answers.length]?.given?.(modal.answers); given !== undefined; given = asks[modal.answers.length]?.given?.(modal.answers)) modal.answers.push(given)
}

const run = (state: TuiState, action: Action, answers: string[]): Effect => {
  state.modal = null
  return { kind: "run", action, answers }
}

const confirming = (state: TuiState, action: Action, answers: string[]): Effect => {
  if (action.confirm.kind === "none") return run(state, action, answers)
  state.modal = { kind: "confirm", action, answers, buffer: "", caret: 0, pick: 0 }
  return NONE
}

/** One action runs at a time, so a second one is turned down before it asks anything. */
const start = (state: TuiState, action: Action): Effect => {
  if (state.run?.status === "running") {
    state.notice = "An action is still running: press o to watch it."
    return NONE
  }
  if (!action.asks?.length) return confirming(state, action, [])
  state.modal = { kind: "ask", action, answers: [], buffer: "", caret: 0, pick: 0 }
  pass(state.modal)
  if (state.modal.answers.length === action.asks.length) return confirming(state, action, state.modal.answers)
  begin(state.modal)
  return NONE
}

const answer = (state: TuiState, modal: Modal, value: string): Effect => {
  modal.answers.push(value)
  pass(modal)
  if (modal.answers.length === modal.action.asks!.length) return confirming(state, modal.action, modal.answers)
  begin(modal)
  return NONE
}

/** Escape in a prompt: back to the question before, and out of the prompt from its first. */
const stepBack = (state: TuiState, modal: Modal) => {
  const asks = modal.action.asks ?? []
  let previous = modal.answers.pop()
  // A question that was not put is not come back to either.
  while (previous !== undefined && asks[modal.answers.length]?.given?.(modal.answers) !== undefined) previous = modal.answers.pop()
  if (previous === undefined) {
    state.modal = null
    return
  }
  modal.kind = "ask"
  begin(modal, previous)
}

const modalKey = (state: TuiState, modal: Modal, key: Key): Effect => {
  if (key.name === "escape") {
    stepBack(state, modal)
    return NONE
  }
  const ask = currentAsk(modal)
  const choices = currentChoices(modal)
  if (choices) {
    const options = choices.options
    const step =
      key.name === "up" || key.name === "k" || (key.ctrl && key.name === "p")
        ? -1
        : key.name === "down" || key.name === "j" || (key.ctrl && key.name === "n")
          ? 1
          : 0
    modal.pick = (modal.pick + step + options.length) % options.length
    const checked = modal.checked
    if (checked && (key.name === "space" || key.sequence === " ")) {
      const value = options[modal.pick]!.value
      modal.checked = checked.includes(value) ? checked.filter((one) => one !== value) : [...checked, value]
      return NONE
    }
    if (key.name !== "return") return NONE
    return answer(state, modal, checked ? options.flatMap((option) => (checked.includes(option.value) ? [option.value] : [])).join(",") : options[modal.pick]!.value)
  }
  if (ask) {
    if (key.name !== "return") {
      edit(modal, key)
      modal.error = undefined
      return NONE
    }
    const value = modal.buffer.trim()
    modal.error = ask.pattern.test(value) ? ask.refuse?.(value) : `That is not ${ask.hint}.`
    return modal.error ? NONE : answer(state, modal, value)
  }
  if (key.name === "left" || key.name === "right" || key.name === "tab") {
    modal.pick = 1 - modal.pick
    return NONE
  }
  // y and n are answers only typed plainly: a chord with either letter is something else.
  const letter = key.ctrl || key.meta ? "" : key.name
  if (letter === "y" || (key.name === "return" && modal.pick === 0)) return run(state, modal.action, modal.answers)
  if (letter === "n" || key.name === "return") state.modal = null
  return NONE
}

/** How far a key moves the cursor; "first" and "last" are its ends. */
type Move = number | "first" | "last"

const PAGE = 10

const moves = (name: string): Move | undefined => {
  switch (name) {
    case "up":
    case "k":
      return -1
    case "down":
    case "j":
      return 1
    case "pageup":
      return -PAGE
    case "pagedown":
      return PAGE
    case "home":
    case "g":
      return "first"
    case "end":
    case "G":
      return "last"
    default:
      return undefined
  }
}

const moved = (at: number, count: number, move: Move) =>
  move === "first" ? 0 : move === "last" ? count - 1 : Math.max(0, Math.min(count - 1, at + move))

const move = (state: TuiState, by: Move) => {
  const step = <T extends { name: string }>(items: T[], selected: string | null) =>
    items[moved(items.findIndex((item) => item.name === selected), items.length, by)]?.name ?? null
  switch (state.screen.name) {
    case "sandboxes":
      state.selected.sandbox = step(listed(state), state.selected.sandbox)
      break
    case "profiles":
      state.selected.profile = step(state.profiles?.profiles ?? [], state.selected.profile)
      break
    case "sandbox":
    case "profile":
      state.cursor = moved(state.cursor, Math.max(1, itemActions(state).length), by)
      break
    // How far these scroll depends on the terminal's size, which is not known here: the far end
    // is left to whoever draws them (view.ts, boundScroll).
    case "run": {
      const run = state.run!
      run.back = by === "first" ? run.lines.length : by === "last" ? 0 : Math.max(0, run.back - by)
      break
    }
    case "help":
      state.screen.top = by === "first" ? 0 : by === "last" ? Number.MAX_SAFE_INTEGER : Math.max(0, state.screen.top + by)
      break
  }
}

const filterKey = (state: TuiState, key: Key): Effect => {
  if (key.name === "up" || key.name === "down") move(state, key.name === "up" ? -1 : 1)
  else if (key.name === "return") state.filter.typing = false
  else if (key.name === "escape") state.filter = { buffer: "", caret: 0, typing: false }
  else edit(state.filter, key)
  settle(state)
  return NONE
}

const back = (state: TuiState) => {
  const screen = state.screen
  switch (screen.name) {
    case "run":
    case "help":
      state.screen = screen.back
      break
    case "sandbox":
      state.screen = { name: "sandboxes" }
      select(state, screen.sandbox)
      break
    case "profile":
      state.screen = { name: "profiles" }
      state.selected.profile = screen.profile
      break
    case "profiles":
      state.screen = { name: "sandboxes" }
      break
    case "sandboxes":
      state.filter = { buffer: "", caret: 0, typing: false }
      settle(state)
      break
  }
}

const open = (state: TuiState, key: Key): Effect => {
  const screen = state.screen
  if (screen.name === "sandboxes" || screen.name === "profiles") {
    const sandbox = subject(state)
    const profile = subjectProfile(state)
    if (sandbox) state.screen = { name: "sandbox", sandbox: sandbox.name }
    else if (profile) state.screen = { name: "profile", profile: profile.name }
    state.cursor = 0
    return NONE
  }
  const action = itemActions(state)[state.cursor]
  return action && key.name === "return" ? start(state, action) : NONE
}

const inspect = (state: TuiState): Effect => {
  const sandbox = subject(state)
  if (!sandbox) return NONE
  if (sandbox.status !== "awake") {
    state.notice = `${sandbox.name} is not awake: nothing runs in it to read.`
    return NONE
  }
  return state.live[sandbox.name]?.status === "reading" ? NONE : { kind: "inspect", sandbox: sandbox.name }
}

export const handleKey = (state: TuiState, key: Key): Effect => {
  const busy = state.run?.status === "running"
  if (key.ctrl && key.name === "c") {
    if (busy && !state.quitArmed) {
      state.quitArmed = true
      state.notice = "An action is running: ctrl+c again to quit anyway, and stop it."
      return NONE
    }
    return { kind: "quit" }
  }
  state.quitArmed = false
  state.notice = null
  if (state.modal) return modalKey(state, state.modal, key)
  if (state.filter.typing) return filterKey(state, key)
  // Outside a prompt a letter is a command, so a chord with that letter must not be one too.
  if (key.ctrl || key.meta) return NONE

  const name = key.sequence.length === 1 && /[!-~]/.test(key.sequence) ? key.sequence : key.name
  const by = moves(name)
  if (by !== undefined) {
    move(state, by)
    return NONE
  }
  switch (name) {
    case "q":
      if (busy) {
        state.notice = "An action is running: wait for it, or ctrl+c twice to quit and stop it."
        return NONE
      }
      return { kind: "quit" }
    case "r":
      return { kind: "refresh" }
    case "?":
      if (state.screen.name !== "help") state.screen = { name: "help", back: state.screen, top: 0 }
      return NONE
    case "o":
      if (state.run && state.screen.name !== "run") state.screen = { name: "run", back: state.screen }
      return NONE
    case "/":
      if (state.screen.name === "sandboxes") state.filter = { ...state.filter, caret: state.filter.buffer.length, typing: true }
      return NONE
    case "tab":
      if (state.screen.name === "sandboxes") state.screen = { name: "profiles" }
      else if (state.screen.name === "profiles") state.screen = { name: "sandboxes" }
      return NONE
    case "i":
      return inspect(state)
    case "escape":
    case "backspace":
    case "left":
      back(state)
      return NONE
    case "return":
    case "right":
      return open(state, key)
    default: {
      const action = keyActions(state).find((a) => a.key === name)
      return action ? start(state, action) : NONE
    }
  }
}
