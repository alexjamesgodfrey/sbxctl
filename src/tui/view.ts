/**
 * The whole screen, drawn from the state and the terminal's size. Every screen is first a list of
 * rows (coloured segments of text), so that it can be measured and cut to the room there is
 * before anything is handed to the renderer.
 */
import { Box, StyledText, Text, type TextChunk, bold as boldText, fg } from "@opentui/core"
import type { Sandbox, Status } from "../core/state.ts"
import { tagsLine, tagsOf } from "../core/tags.ts"
import { type Action, commandLine } from "./actions.ts"
import {
  currentAsk,
  currentChoices,
  groups,
  itemActions,
  keyActions,
  type Group,
  type Live,
  type ProfileInfo,
  type RunState,
  shortRepo,
  stepOf,
  subject,
  subjectProfile,
  type Theme,
  type TuiState,
  unreadText,
} from "./state.ts"

const PALETTES = {
  dark: {
    text: "#d0d0d0",
    dim: "#7a7a7a",
    accent: "#5fafd7",
    ok: "#5fd75f",
    warn: "#d7af00",
    bad: "#ff5f5f",
    border: "#5f5f5f",
    selected: "#1c3a4f",
    modal: "#161616",
    track: "#303030",
  },
  light: {
    text: "#262626",
    dim: "#6e6e6e",
    accent: "#0a6aa1",
    ok: "#1f8a3b",
    warn: "#9a6a00",
    bad: "#c8312b",
    border: "#b4b4b4",
    selected: "#d4e8f5",
    modal: "#ffffff",
    track: "#dcdcdc",
  },
} as const satisfies Record<Theme, Record<string, string>>

/** The palette in use; `view` sets it from the state's theme before drawing. */
const COLORS: { -readonly [K in keyof typeof PALETTES.dark]: string } = { ...PALETTES.dark }

type Tone = "text" | "dim" | "accent" | "ok" | "warn" | "bad"

const SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

const spinner = (frame: number) => SPINNER[frame % SPINNER.length]!

// ---------------------------------------------------------------- rows of text

type Segment = { text: string; color?: string; bold?: boolean }
type Row = { segments: Segment[]; background?: string }

const segment = (text: string, color: string = COLORS.text, bold = false): Segment => ({ text, color, bold })
const row = (...segments: Segment[]): Row => ({ segments })
const BLANK: Row = { segments: [] }

/** One row of the terminal: what does not fit ends in an ellipsis. */
const line = ({ segments, background }: Row, width: number) => {
  let room = width
  const chunks: TextChunk[] = []
  for (const part of segments) {
    if (room <= 0) break
    const text = part.text.length > room ? `${part.text.slice(0, Math.max(0, room - 1))}…` : part.text
    room -= text.length
    chunks.push(fg(part.color ?? COLORS.text)(part.bold ? boldText(text) : text))
  }
  if (background && room > 0) chunks.push(fg(COLORS.text)(" ".repeat(room)))
  return Text({ content: new StyledText(chunks), ...(background ? { bg: background } : {}), height: 1 })
}

const pad = (text: string, width: number) =>
  text.length >= width ? `${text.slice(0, Math.max(0, width - 2))}… ` : text + " ".repeat(width - text.length)

const wrap = (text: string, width: number) => {
  const lines: string[] = []
  let current = ""
  for (const word of text.split(/\s+/)) {
    if (current && current.length + 1 + word.length > width) {
      lines.push(current)
      current = word
    } else current = current ? `${current} ${word}` : word
  }
  if (current) lines.push(current)
  return lines
}

/** Fold a line of output at the width, between words where it can, the rest indented under it. */
const fold = (text: string, width: number) => {
  if (width < 4) return [text.slice(0, Math.max(0, width))]
  const rows: string[] = []
  let rest = text
  for (let room = width; rest.length > room; room = width - 2) {
    const space = rest.lastIndexOf(" ", room)
    // A space far to the left would leave the row mostly empty: a long word or a URL is cut instead.
    const between = space > room / 2
    rows.push(`${rows.length ? "  " : ""}${rest.slice(0, between ? space : room)}`)
    rest = rest.slice(between ? space + 1 : room)
  }
  return [...rows, `${rows.length ? "  " : ""}${rest}`]
}

/** Titles from elsewhere may carry emoji, which take two columns and break the layout. */
const plain = (text: string) => text.replace(/\p{Extended_Pictographic}\uFE0F?\s*/gu, "").trim()

const mix = (from: string, to: string, amount: number) => {
  const channel = (hex: string, i: number) => Number.parseInt(hex.slice(1 + 2 * i, 3 + 2 * i), 16)
  const t = Math.max(0, Math.min(1, amount))
  return `#${[0, 1, 2].map((i) => Math.round(channel(from, i) + (channel(to, i) - channel(from, i)) * t).toString(16).padStart(2, "0")).join("")}`
}

/** Which of `count` rows to show in `room`, around the cursor, leaving a row for each "more". */
const windowed = (count: number, cursor: number, room: number) => {
  if (count <= room) return { start: 0, end: count }
  if (room < 3) return { start: cursor, end: cursor + 1 }
  const shown = room - 2
  let start = Math.min(Math.max(0, cursor - Math.floor(shown / 2)), count - shown)
  let end = start + shown
  if (start === 0) end = room - 1
  else if (end === count) start = count - (room - 1)
  return { start, end }
}

/** A list too long for its room keeps the cursor's row in sight and says there is more. */
const scrolled = (rows: Row[], cursor: number, room: number): Row[] => {
  if (rows.length <= room) return rows
  const { start, end } = windowed(rows.length, cursor, room)
  return [
    ...(start > 0 ? [row(segment("  ↑ more", COLORS.dim))] : []),
    ...rows.slice(start, end),
    ...(end < rows.length ? [row(segment("  ↓ more", COLORS.dim))] : []),
  ]
}

/** Rows that are not a list: when there are too many, the last one shown says so. */
const clipped = (rows: Row[], room: number): Row[] =>
  rows.length <= room ? rows : room <= 0 ? [] : room === 1 ? rows.slice(0, 1) : [...rows.slice(0, room - 1), row(segment("…", COLORS.dim))]

/** Sentences cut short end in an ellipsis. */
const prose = (lines: string[], room: number, width: number, color: string): Row[] => {
  const kept = lines.slice(0, Math.max(0, room))
  if (kept.length && kept.length < lines.length) kept[kept.length - 1] = `${kept.at(-1)!.slice(0, Math.max(0, width - 2))} …`
  return kept.map((text) => row(segment(text, color)))
}

/** Rows scrolled freely, from `top`: where there is more either way, the edge row says so. */
const paged = (rows: Row[], top: number, room: number): Row[] => {
  if (rows.length <= room) return rows
  const shown = rows.slice(top, top + room)
  if (top > 0) shown[0] = row(segment("  ↑ more", COLORS.dim))
  if (top + room < rows.length) shown[shown.length - 1] = row(segment("  ↓ more", COLORS.dim))
  return shown
}

// ---------------------------------------------------------------- times and statuses

const ago = (at: number, now: number) => {
  const minutes = Math.max(0, Math.floor((now - at) / 60_000))
  if (minutes < 1) return "just now"
  if (minutes < 60) return `${minutes}m ago`
  if (minutes < 48 * 60) return `${Math.floor(minutes / 60)}h ago`
  return `${Math.floor(minutes / 1440)}d ago`
}

const took = (ms: number) => {
  const seconds = Math.max(0, Math.round(ms / 1000))
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`
}

const stamp = (at: number) => {
  const d = new Date(at)
  const two = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

const MARKS: Record<Status, { mark: string; tone: Tone }> = {
  awake: { mark: "●", tone: "ok" },
  asleep: { mark: "○", tone: "dim" },
  new: { mark: "◇", tone: "accent" },
  crashed: { mark: "✗", tone: "bad" },
}

/** When it got into the state it is in; the store keeps seconds. */
const since = (sandbox: Sandbox) => ((sandbox.status === "awake" ? sandbox.wokeAt : sandbox.sleptAt) ?? sandbox.createdAt) * 1000

const statusNote = (sandbox: Sandbox, now: number) => {
  switch (sandbox.status) {
    case "awake":
      return `woke ${ago(since(sandbox), now)}`
    case "asleep":
      return `slept ${ago(since(sandbox), now)}`
    case "new":
      return "never booted"
    case "crashed":
      return "its instance stopped without a snapshot"
  }
}

// ---------------------------------------------------------------- sandboxes

/**
 * What the configuration says of a sandbox's profile; nothing while the configuration is unread.
 * For one sandbox: the provider it is on, which in a profile with several need not be the first.
 */
const profileNote = (state: TuiState, info: ProfileInfo | undefined, gap: string, sandbox?: Sandbox): Segment =>
  !state.profiles
    ? segment("")
    : !info
      ? segment(`${gap}not in the configuration`, COLORS.warn)
      : "error" in info
        ? segment(`${gap}✗ does not resolve`, COLORS.bad)
        : segment(`${gap}${sandbox ? (info.providers.find((one) => one.name === sandbox.plugins.core?.provider)?.description ?? info.provider) : providersNote(info)}`, COLORS.dim)

/** A profile's provider, and the names of the others a sandbox of it can be made on. */
const providersNote = (info: { provider: string; providers: ReadonlyArray<{ name: string }> }) =>
  `${info.provider}${info.providers.length > 1 ? ` (or ${info.providers.slice(1).map((one) => one.name).join(", ")})` : ""}`

const groupHeading = (state: TuiState, group: Group): Row =>
  row(segment(group.profile, COLORS.dim, true), segment(group.isDefault ? " · default" : "", COLORS.accent), profileNote(state, group.info, "  "))

/** The list, and which of its rows the cursor is on. */
const sandboxList = (state: TuiState): { rows: Row[]; cursor: number } => {
  const all = groups(state)
  const longest = Math.max(0, ...all.flatMap((group) => group.sandboxes.map((sandbox) => sandbox.name.length)))
  const nameWidth = Math.min(20, Math.max(8, longest) + 2)
  const rows: Row[] = []
  let cursor = 0
  for (const group of all) {
    if (rows.length) rows.push(BLANK)
    rows.push(groupHeading(state, group))
    for (const sandbox of group.sandboxes) {
      const selected = sandbox.name === state.selected.sandbox
      if (selected) cursor = rows.length
      const { mark, tone } = MARKS[sandbox.status]
      rows.push({
        segments: [
          segment(selected ? "› " : "  ", COLORS.accent, true),
          segment(`${mark} `, COLORS[tone], true),
          segment(pad(sandbox.name, nameWidth), COLORS.text, true),
          segment(pad(sandbox.status, 9), COLORS[tone]),
          segment(pad(ago(since(sandbox), state.now), 10), COLORS.dim),
          sandbox.repo ? segment(shortRepo(sandbox.repo)) : segment("—", COLORS.dim),
        ],
        ...(selected ? { background: COLORS.selected } : {}),
      })
    }
  }
  return { rows, cursor }
}

const field = (label: string, ...value: Segment[]): Row => row(segment(pad(label, 10), COLORS.dim), ...value)

const when = (seconds: number | null, now: number): Segment[] =>
  seconds === null ? [segment("—", COLORS.dim)] : [segment(ago(seconds * 1000, now)), segment(`  ${stamp(seconds * 1000)}`, COLORS.dim)]

/** What a plugin recorded, read aloud: `{ registered: true, nodeId: "n1" }` is "registered, node id n1". */
const recorded = (data: Record<string, unknown>) =>
  Object.entries(data)
    .map(([key, value]) => {
      const words = key.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase()
      if (typeof value === "boolean") return value ? words : `not ${words}`
      return `${words} ${typeof value === "string" || typeof value === "number" ? value : JSON.stringify(value)}`
    })
    .join(", ")

const LISTED = 5

/** What runs in a sandbox, as far as it has been read. Nothing runs in one that is not awake. */
const liveRows = (state: TuiState, sandbox: Sandbox): Row[] => {
  if (sandbox.status !== "awake") return []
  const live: Live | undefined = state.live[sandbox.name]
  const heading = (...note: Segment[]) => row(segment(pad("Live", 10), COLORS.dim, true), ...note)
  if (!live) return [heading(segment("press i to read what runs in it", COLORS.dim))]
  if (live.status === "reading") {
    return [heading(segment(`${spinner(state.frame)} reading`, COLORS.accent, true), segment(`  ${took(state.now - live.since)}`, COLORS.dim))]
  }
  if (live.status === "failed") {
    return [heading(segment("✗ could not read", COLORS.bad, true), segment(`  ${ago(live.at, state.now)} · i tries again`, COLORS.dim)), row(segment(`  ${live.error}`, COLORS.bad))]
  }
  const { boot, setup, threads, containers } = live.details
  const part = (label: string, ...value: Segment[]) => row(segment(pad(`  ${label}`, 10), COLORS.dim), ...value)
  const none = (text: string) => segment(`— ${text}`, COLORS.dim)
  const open = threads?.filter((thread) => !thread.archived) ?? []
  const archived = (threads?.length ?? 0) - open.length
  const running = containers ?? []
  const more = (count: number) => (count > LISTED ? [row(segment(`    … and ${count - LISTED} more`, COLORS.dim))] : [])
  const widest = (texts: string[]) => Math.min(26, Math.max(0, ...texts.map((text) => text.length)) + 2)
  return [
    heading(segment(`read ${ago(live.at, state.now)} · i reads again`, COLORS.dim)),
    part(
      "Boot",
      boot === null
        ? none("no boot recorded")
        : segment(boot, boot === "ready" ? COLORS.ok : boot.startsWith("failed") ? COLORS.bad : COLORS.accent, boot !== "ready"),
    ),
    part(
      "Setup",
      ...(setup === null
        ? [none("no setup script has run")]
        : [
            setup.exitCode === 0 ? segment("✓ succeeded", COLORS.ok) : segment(`✗ failed (exit ${setup.exitCode})`, COLORS.bad, true),
            segment(`  ${ago(Date.parse(setup.at), state.now)}`, COLORS.dim),
          ]),
    ),
    part(
      "Threads",
      ...(threads === null
        ? [none("T3 did not answer")]
        : [segment(open.length ? `${open.length} open` : "none open", open.length ? COLORS.text : COLORS.dim), segment(archived ? ` · ${archived} archived` : "", COLORS.dim)]),
    ),
    // The title comes last: it is what a narrow panel can cut.
    ...open.slice(0, LISTED).map((thread) => {
      const busy = thread.status === "running"
      return row(
        segment(busy ? "    ● " : "    ○ ", busy ? COLORS.accent : COLORS.dim, true),
        segment(pad(thread.status, widest(open.map((each) => each.status))), busy ? COLORS.accent : COLORS.dim, busy),
        segment(plain(thread.title)),
        segment(thread.updatedAt ? `  ${ago(Date.parse(thread.updatedAt), state.now)}` : "", COLORS.dim),
      )
    }),
    ...more(open.length),
    part(
      "Docker",
      containers === null
        ? none("not in this sandbox")
        : segment(running.length ? `${running.length} running` : "nothing running", running.length ? COLORS.text : COLORS.dim),
    ),
    ...running.slice(0, LISTED).map((each) =>
      row(
        segment(`    ${pad(each.name, widest(running.map((c) => c.name)))}`),
        segment(pad(each.image, widest(running.map((c) => c.image))), COLORS.dim),
        segment(each.status, COLORS.dim),
      ),
    ),
    ...more(running.length),
  ]
}

const sandboxDetails = (state: TuiState, sandbox: Sandbox): Row[] => {
  const { mark, tone } = MARKS[sandbox.status]
  const profile = state.profiles?.profiles.find((p) => p.name === sandbox.profile)
  // Its tags have a line of their own.
  const plugins = Object.entries(sandbox.plugins)
    .map(([id, data]): [string, Record<string, unknown>] => [id, id === "core" ? Object.fromEntries(Object.entries(data).filter(([key]) => key !== "tags")) : data])
    .filter(([id, data]) => id !== "core" || Object.keys(data).length > 0)
  const older = sandbox.snapshotHistory.length
  return [
    row(segment(`${mark} ${sandbox.status}`, COLORS[tone], true), segment(` · ${statusNote(sandbox, state.now)}`, COLORS.dim)),
    field("Profile", segment(sandbox.profile), profileNote(state, profile, " · ", sandbox)),
    field("Repo", sandbox.repo ? segment(shortRepo(sandbox.repo)) : segment("— none", COLORS.dim)),
    field("Branch", sandbox.branch ? segment(sandbox.branch) : segment("the repo's default", COLORS.dim)),
    field("Workdir", segment(sandbox.workdir)),
    field("Tags", tagsLine(tagsOf(sandbox.plugins.core?.tags)) ? segment(tagsLine(tagsOf(sandbox.plugins.core?.tags))) : segment("— none", COLORS.dim)),
    field("Instance", sandbox.instanceId ? segment(sandbox.instanceId) : segment("— none running", COLORS.dim)),
    field(
      "Snapshot",
      sandbox.snapshotId ? segment(sandbox.snapshotId) : segment("— none yet", COLORS.dim),
      segment(older ? ` · ${older} older` : "", COLORS.dim),
    ),
    field("Created", ...when(sandbox.createdAt, state.now)),
    field("Woke", ...when(sandbox.wokeAt, state.now)),
    field("Slept", ...when(sandbox.sleptAt, state.now)),
    row(segment(pad("Plugins", 10), COLORS.dim, true), segment(plugins.length ? "" : "nothing recorded", COLORS.dim)),
    ...plugins.map(([id, data]) => row(segment(pad(`  ${id}`, 16)), segment(recorded(data), COLORS.dim))),
  ]
}

// ---------------------------------------------------------------- profiles

const counted = (sandboxes: Sandbox[]) => {
  const awake = sandboxes.filter((sandbox) => sandbox.status === "awake").length
  return `${sandboxes.length}${awake ? ` · ${awake} awake` : ""}`
}

/** The plugins take what is left of the row. */
const PROFILE_COLUMNS = [
  ["PROFILE", 24],
  ["PROVIDER", 26],
  ["SANDBOXES", 13],
] as const

const profileList = (state: TuiState): { rows: Row[]; cursor: number } => {
  const profiles = state.profiles?.profiles ?? []
  // As wide as the longest name with its mark and " · default" (a name may be 63 long).
  const first = Math.max(PROFILE_COLUMNS[0][1], ...profiles.map((profile) => profile.name.length + 2 + (profile.name === state.profiles?.defaultProfile ? " · default".length : 0) + 1))
  const rows = [row(...PROFILE_COLUMNS.map(([title, width], at) => segment(pad(title, at === 0 ? first : width), COLORS.dim, true)), segment("PLUGINS", COLORS.dim, true))]
  let cursor = 0
  for (const profile of profiles) {
    const selected = profile.name === state.selected.profile
    if (selected) cursor = rows.length
    const isDefault = profile.name === state.profiles?.defaultProfile
    const name = [
      segment(selected ? "› " : "  ", COLORS.accent, true),
      segment(profile.name, COLORS.text, true),
      segment(pad(isDefault ? " · default" : "", first - 2 - profile.name.length), COLORS.accent),
    ]
    rows.push({
      segments:
        "error" in profile
          ? [...name, segment(`✗ ${profile.error}`, COLORS.bad)]
          : [
              ...name,
              segment(pad(providersNote(profile), PROFILE_COLUMNS[1][1])),
              segment(pad(counted((state.sandboxes ?? []).filter((sandbox) => sandbox.profile === profile.name)), PROFILE_COLUMNS[2][1])),
              segment(profile.plugins.join(", "), COLORS.dim),
            ],
      ...(selected ? { background: COLORS.selected } : {}),
    })
  }
  return { rows, cursor }
}

const profileDetails = (state: TuiState, profile: ProfileInfo, width: number): Row[] => {
  const label = (text: string) => segment(pad(text, 12), COLORS.dim)
  if ("error" in profile) {
    return [
      row(segment("✗ does not resolve", COLORS.bad, true)),
      ...wrap(profile.error, width).map((text) => row(segment(text, COLORS.bad))),
      row(segment("Fix the configuration, then press r to read it again.", COLORS.dim)),
    ]
  }
  const mine = (state.sandboxes ?? []).filter((sandbox) => sandbox.profile === profile.name)
  const plugins = wrap(profile.plugins.join(", ") || "none", Math.max(8, width - 12))
  return [
    // Each one a sandbox of it can be made on, and how a new one gets there.
    ...profile.providers.map((one, i) =>
      row(label(i === 0 ? "Provider" : ""), segment(one.description), segment(profile.providers.length > 1 ? (i === 0 ? "  for new sandboxes, unless another is chosen" : `  --provider ${one.name}`) : "", COLORS.dim)),
    ),
    row(label("Repo"), profile.defaultRepo ? segment(profile.defaultRepo) : segment("— none", COLORS.dim), segment("  for new sandboxes", COLORS.dim)),
    ...plugins.map((text, i) => row(label(i === 0 ? "Plugins" : ""), segment(text))),
    row(
      label("Sandboxes"),
      ...(mine.length
        ? mine.flatMap((sandbox) => [segment(`${MARKS[sandbox.status].mark} `, COLORS[MARKS[sandbox.status].tone], true), segment(`${sandbox.name}  `)])
        : [segment("none", COLORS.dim)]),
    ),
  ]
}

// ---------------------------------------------------------------- actions

/** The actions with their keys; with a cursor, one of them is the choice enter would run. */
const actionRows = (actions: Action[], cursor: number | null): Row[] =>
  actions.map((action, index) => {
    const selected = index === cursor
    return {
      segments: [
        segment(selected ? "› " : "  ", COLORS.accent, true),
        segment(pad(action.key, 3), COLORS.accent, true),
        segment(action.label, COLORS.text, selected),
      ],
      ...(selected ? { background: COLORS.selected } : {}),
    }
  })

const heading = (text: string): Row => row(segment(text, COLORS.dim, true))

/**
 * An open sandbox or profile: what is recorded about it, what was read from it, then its
 * actions under the cursor and what the chosen one would do. Short of room, the explanation goes
 * first, then the end of the record; what was asked for (the read, the actions) stays.
 */
const itemScreen = (record: Row[], read: Row[], state: TuiState, inner: number, room: number): Row[] => {
  const actions = itemActions(state)
  if (!actions.length) return clipped([...record, ...read], room)
  const effect = wrap(actions[state.cursor]!.effect, inner).map((text) => row(segment(text, COLORS.dim)))
  const least = Math.min(actions.length, 3)
  const above = room - 2 - least
  const kept = clipped(read, Math.max(0, above - 1))
  const shown = [...clipped(record, Math.max(1, above - kept.length)), ...kept]
  const left = room - shown.length - 2
  const explained = left - actions.length >= effect.length + 1
  return [
    ...shown,
    BLANK,
    heading("Actions"),
    ...scrolled(actionRows(actions, state.cursor), state.cursor, Math.max(least, left - (explained ? effect.length + 1 : 0))),
    ...(explained ? [BLANK, ...effect] : []),
  ]
}

// ---------------------------------------------------------------- the first read

/** A light going back and forth: how long reading takes is not known. */
const waitingBar = (width: number, frame: number): Segment[] => {
  const center = ((width - 1) * (1 - Math.cos(frame * 0.08))) / 2
  const cells = Array.from({ length: width }, (_, i) => {
    const glow = Math.max(0, 1 - Math.abs(i - center) / 7)
    return glow > 0 ? segment("━", mix(COLORS.track, COLORS.accent, glow ** 0.7)) : segment("─", COLORS.track)
  })
  return cells.reduce<Segment[]>((merged, cell) => {
    const last = merged.at(-1)
    if (last && last.color === cell.color) last.text += cell.text
    else merged.push({ ...cell })
    return merged
  }, [])
}

const loadingScreen = (state: TuiState, inner: number, room: number): Row[] => {
  const barWidth = Math.max(10, Math.min(52, inner - 12))
  const centred = (...segments: Segment[]) => {
    const length = segments.reduce((n, s) => n + s.text.length, 0)
    return row(segment(" ".repeat(Math.max(0, Math.floor((inner - length) / 2)))), ...segments)
  }
  const card = [
    centred(segment(spinner(state.frame), COLORS.accent, true), segment("  Reading the sandboxes", COLORS.text, true)),
    centred(segment("Sleepable cloud dev sandboxes", COLORS.dim)),
    BLANK,
    centred(...waitingBar(barWidth, state.frame)),
    BLANK,
    centred(segment("the configuration and the local state · nothing is woken", COLORS.dim)),
  ]
  return [...Array.from({ length: Math.max(0, Math.floor((room - card.length) / 2) - 1) }, () => BLANK), ...card]
}

// ---------------------------------------------------------------- an action's output

const outputColor = (text: string) =>
  /^\s*(ok\b|✓)/.test(text) || text === "ready"
    ? COLORS.ok
    : /^\s*(FIX\b|✗)|^not ready/.test(text)
      ? COLORS.bad
      : /^\s+→|^sbx(ctl)?: warning/.test(text)
        ? COLORS.warn
        : COLORS.text

const refusal = (forced: Action, inner: number) =>
  wrap(`sbx refused. Press ${forced.key} to insist: “${forced.label.replace(/…$/, "")}”. It asks first.`, inner)

/** The rows the run screen has for output: the frame, its three rows of heading and any hint taken off. */
const outputRoom = (run: RunState, width: number, height: number) =>
  Math.max(1, height - 7 - (run.forced && run.status === "failed" ? refusal(run.forced, width - 4).length + 1 : 0))

/** How many lines back the output scrolls before its first row is at the top. */
const scrollLimit = (run: RunState, width: number, height: number) => {
  let over = run.lines.reduce((rows, text) => rows + fold(text, width - 4).length, 0) - outputRoom(run, width, height)
  let back = 0
  while (over > 0) over -= fold(run.lines[run.lines.length - 1 - back++]!, width - 4).length
  return back
}

const runScreen = (state: TuiState, run: RunState, width: number, height: number): Row[] => {
  const inner = width - 4
  const status =
    run.status === "running"
      ? segment(`${spinner(state.frame)} running`, COLORS.accent, true)
      : run.status === "ok"
        ? segment("✓ finished", COLORS.ok, true)
        : segment(`✗ failed (exit ${run.exitCode})`, COLORS.bad, true)
  const folded = run.lines.flatMap((text) => fold(text, inner).map((part) => row(segment(part, outputColor(text)))))
  const below = run.lines.slice(run.lines.length - run.back).reduce((rows, text) => rows + fold(text, inner).length, 0)
  const room = outputRoom(run, width, height)
  const top = Math.max(0, folded.length - below - room)
  return [
    row(
      status,
      segment(`   ${run.action.title}`, COLORS.text, true),
      segment(`   ${took((run.endedAt ?? state.now) - run.startedAt)}`, COLORS.dim),
      segment(run.back ? `   ${run.back} lines back · G follows the end` : "", COLORS.warn),
    ),
    row(segment(`$ ${commandLine(run.command)}`, COLORS.dim)),
    BLANK,
    ...folded.slice(top, top + room),
    ...(run.forced && run.status === "failed" ? [BLANK, ...refusal(run.forced, inner).map((text) => row(segment(text, COLORS.warn, true)))] : []),
  ]
}

// ---------------------------------------------------------------- help

const HELP: [string, string][] = [
  ["↑ ↓  j k", "move, or scroll; g G go to the ends"],
  ["enter", "open; inside, run the chosen action"],
  ["esc", "back; in a prompt, back one question"],
  ["/", "filter by name, profile, repo or tag"],
  ["tab", "the profiles, and back to the sandboxes"],
  ["n  N", "new sandbox · new profile (on the profiles)"],
  ["w  s", "wake a sandbox · sleep it"],
  ["p  t", "pair with T3 Code · run setup scripts"],
  ["l  a  u", "logs · plan · activity: what is in use in it"],
  ["m", "tags: note something on a sandbox, or take it away"],
  ["x  f", "remove (a sandbox, or a profile of yours) · remove anyway, once sbx refused"],
  ["i", "read what runs in an awake sandbox"],
  ["d  z", "profile: doctor · sleep idle sandboxes"],
  ["c  e", "profile: its settings and where they come from · change one of yours"],
  ["R", "profile: rename one of yours"],
  ["o", "the last action's output"],
  ["r", "read everything again"],
  ["?  q", "help · quit (mid-action: ctrl+c twice)"],
]

const helpRows = (inner: number): Row[] => [
  ...HELP.map(([key, what]) => row(segment(pad(`  ${key}`, 14), COLORS.accent, true), segment(what))),
  BLANK,
  ...wrap(
    "A key acts only where it applies: a sleeping sandbox has no sleep. Every action runs the same sbx command you could type, shown before it runs. The list reads itself again every few seconds.",
    inner,
  ).map((text) => row(segment(text, COLORS.dim))),
]

// ---------------------------------------------------------------- prompts

/** A line being typed, with its caret; a long one scrolls to keep the caret in sight. */
const typed = (field: { buffer: string; caret: number }, room: number): Segment[] => {
  let { buffer, caret } = field
  const fits = Math.max(4, room - 1)
  if (buffer.length >= fits) {
    const from = Math.max(0, Math.min(caret - fits + 2, buffer.length - fits + 1))
    const shown = buffer.slice(from, from + fits - 1)
    buffer = `${from > 0 ? "…" : ""}${shown.slice(from > 0 ? 1 : 0)}`
    caret = Math.min(buffer.length, caret - from)
  }
  const before = buffer.slice(0, caret)
  const after = buffer.slice(caret)
  return after ? [segment(before), segment("▏", COLORS.accent, true), segment(after)] : [segment(before), segment("█")]
}

type Part = { kind: "effect" | "hint" | "gap" } | { kind: "rows"; rows: Row[] } | { kind: "list"; rows: Row[]; cursor: number }

const modalBox = (state: TuiState, width: number, height: number) => {
  const modal = state.modal!
  const action = modal.action
  const inner = Math.max(12, Math.min(width - 8, 96) - 4)
  const ask = currentAsk(modal)
  const choices = currentChoices(modal)
  const step = stepOf(modal)
  const stage = segment(step.of > 1 ? `${step.at} of ${step.of}` : "", COLORS.dim)
  const keys = (text: string) => row(segment(text, COLORS.dim), segment("  "), stage)
  const parts: Part[] = [{ kind: "effect" }, { kind: "gap" }]
  if (ask && choices) {
    const many = modal.checked
    const options = choices.options.map((option, i): Row => {
      const here = i === modal.pick
      // Several taken: a box for each, checked or not, wherever the cursor is.
      const on = many ? many.includes(option.value) : here
      return row(
        segment(here ? "› " : "  ", COLORS.accent, true),
        segment(many ? (on ? "[x] " : "[ ] ") : on ? "(•) " : "( ) ", on ? COLORS.accent : COLORS.dim, on),
        segment(option.label, here || (many && on) ? COLORS.text : COLORS.dim, here),
      )
    })
    parts.push(
      { kind: "rows", rows: [row(segment(ask.label, COLORS.accent, true))] },
      { kind: "hint" },
      { kind: "gap" },
      { kind: "list", rows: options, cursor: modal.pick },
      { kind: "gap" },
      { kind: "rows", rows: [keys(many ? "↑↓ move · space checks · enter takes them · esc back" : "↑↓ choose · enter takes it · esc back")] },
    )
  } else if (ask) {
    const label = `${ask.label}: `
    parts.push(
      { kind: "rows", rows: [row(segment(label, COLORS.accent, true), ...typed(modal, inner - label.length))] },
      { kind: "hint" },
      { kind: "rows", rows: [keys("enter takes it · esc back")] },
    )
  } else {
    const command = wrap(`$ ${commandLine(action.command(modal.answers))}`, inner).map((text) => row(segment(text, COLORS.dim)))
    const choice = (index: number, label: string) =>
      modal.pick === index ? segment(`› ${label}`, COLORS.accent, true) : segment(`  ${label}`, COLORS.dim)
    parts.push(
      { kind: "rows", rows: command },
      { kind: "gap" },
      { kind: "rows", rows: [row(choice(0, "Yes"), segment("    "), choice(1, "No")), keys("enter takes it · ← → choose · y yes · n no · esc back")] },
    )
  }
  if (modal.error) parts.push({ kind: "rows", rows: wrap(modal.error, inner).map((text) => row(segment(text, COLORS.bad))) })

  // Short of room, what explains gives way to what must be answered: gaps first, then the text.
  const effect = wrap(action.effectFor?.(modal.answers) ?? action.effect, inner)
  const hint = ask ? wrap(ask.hint, inner) : []
  const list = parts.find((part) => part.kind === "list")
  const gaps = parts.filter((part) => part.kind === "gap").length
  const fixed = parts.reduce((n, part) => n + (part.kind === "rows" ? part.rows.length : 0), 0)
  let over = effect.length + hint.length + gaps + (list?.rows.length ?? 0) + fixed - Math.max(6, height - 4)
  const take = (size: number, least: number) => {
    const cut = Math.max(0, Math.min(over, size - least))
    over -= cut
    return size - cut
  }
  const roomy = over <= 0
  if (!roomy) over -= gaps
  let effectRows = take(effect.length, 2)
  let hintRows = take(hint.length, 1)
  const listRows = list ? take(list.rows.length, Math.min(list.rows.length, 3)) : 0
  effectRows = take(effectRows, 0)
  hintRows = take(hintRows, 0)
  const rows = parts.flatMap((part): Row[] => {
    switch (part.kind) {
      case "effect":
        return prose(effect, effectRows, inner, COLORS.text)
      case "hint":
        return prose(hint, hintRows, inner, COLORS.dim)
      case "gap":
        return roomy ? [BLANK] : []
      case "rows":
        return part.rows
      case "list":
        return scrolled(part.rows, part.cursor, listRows)
    }
  })
  return Box(
    {
      position: "absolute",
      top: Math.max(1, Math.min(6, height - 3 - rows.length)),
      left: Math.max(0, Math.floor((width - inner - 4) / 2)),
      width: inner + 4,
      border: true,
      borderStyle: "rounded",
      borderColor: action.confirm.kind === "yes" && action.confirm.destructive ? COLORS.warn : COLORS.accent,
      title: ` ${action.title} `,
      titleColor: COLORS.text,
      backgroundColor: COLORS.modal,
      flexDirection: "column",
      paddingLeft: 1,
      paddingRight: 1,
      zIndex: 10,
    },
    // Each row painted to its end, so that nothing of the screen behind shows through.
    ...rows.map((each) => line({ ...each, background: COLORS.modal }, inner)),
  )
}

// ---------------------------------------------------------------- the frame around them

const summary = (state: TuiState): Segment[] => {
  const all = state.sandboxes
  if (!all) return []
  const count = (status: Status) => all.filter((sandbox) => sandbox.status === status).length
  const dot = segment(" · ", COLORS.dim)
  return [
    segment(state.loading ? `${spinner(state.frame)} ` : "", COLORS.accent, true),
    segment(`${all.length} sandbox${all.length === 1 ? "" : "es"}`, COLORS.text, true),
    dot,
    count("awake") ? segment(`${count("awake")} awake`, COLORS.ok, true) : segment("none awake", COLORS.dim),
    ...(count("crashed") ? [dot, segment(`${count("crashed")} crashed`, COLORS.bad, true)] : []),
  ]
}

/** Key hints, most useful first: those that do not fit are left out from the end. */
const fitted = (hints: string[], always: string[], width: number) => {
  const kept = [...hints]
  const text = () => ` ${[...kept, ...always].join(" · ")} `
  while (kept.length && text().length > width - 4) kept.pop()
  return text().slice(0, Math.max(0, width - 2))
}

const footer = (state: TuiState, width: number): string => {
  const modal = state.modal
  if (modal) {
    const back = modal.answers.length > 0 ? "esc back" : "esc close"
    const keys = currentChoices(modal)
      ? modal.checked
        ? "↑↓ move · space check · enter ok"
        : "↑↓ choose · enter ok"
      : modal.kind === "ask"
        ? "type · enter ok"
        : "enter takes the choice · y yes · n no"
    return fitted([keys], [back], width)
  }
  if (state.filter.typing) return fitted(["type to filter", "↑↓ move"], ["enter keep", "esc clear"], width)
  if (!state.sandboxes) return fitted(["r read again"], ["? help", "q quit"], width)
  // The actions' own keys come last: the screen lists them too, with their names in full.
  const acts = keyActions(state).map((action) => `${action.key} ${action.id}`)
  const output = state.run ? ["o output"] : []
  const live = subject(state)?.status === "awake" ? ["i live"] : []
  const always = ["? help", "q quit"]
  switch (state.screen.name) {
    case "sandboxes":
      return fitted(["↑↓ move", "enter open", "/ filter", "tab profiles", ...live, ...output, ...acts, "r refresh"], always, width)
    case "sandbox":
      return fitted(["↑↓ choose", "enter run", "esc back", ...live, ...output, ...acts, "r refresh"], always, width)
    case "profiles":
      return fitted(["↑↓ move", "enter open", "tab sandboxes", ...output, ...acts, "r refresh"], always, width)
    case "profile":
      return fitted(["↑↓ choose", "enter run", "esc back", ...output, ...acts, "r refresh"], always, width)
    case "run":
      return state.run?.status === "running"
        ? fitted(["esc back (it keeps running)", "↑↓ scroll"], ["ctrl+c twice to stop it and quit"], width)
        : fitted(["esc back", ...acts, "↑↓ scroll"], always, width)
    case "help":
      return fitted(["↑↓ scroll"], ["esc back", "q quit"], width)
  }
}

const title = (state: TuiState, width: number): string => {
  const screen = state.screen
  switch (screen.name) {
    case "sandboxes":
      return width >= 44 ? " sbx · sleepable cloud dev sandboxes " : " sbx "
    case "sandbox":
      return ` ${screen.sandbox} `
    case "profiles":
      return " sbx · profiles "
    case "profile":
      return ` profile ${screen.profile} `
    case "run":
      return " Action "
    case "help":
      return " Help "
  }
}

const columns = (left: Row[], right: Row[], leftWidth: number, rightWidth: number) =>
  Box(
    { flexDirection: "row" },
    Box({ width: leftWidth + 2, flexDirection: "column" }, ...left.map((each) => line(each, leftWidth))),
    Box({ flexGrow: 1, flexDirection: "column" }, ...right.map((each) => line(each, rightWidth))),
  )

/** The home screen: the list, and beside it (or under it, in a narrow terminal) the sandbox under the cursor. */
const sandboxesScreen = (state: TuiState, inner: number, room: number) => {
  const filter = state.filter
  const unread = unreadText(state)
  const head: Row[] = [
    ...(unread ? [row(segment(unread, COLORS.bad, true))] : []),
    ...(filter.typing
      ? [row(segment("/ ", COLORS.accent, true), ...typed(filter, inner - 2))]
      : filter.buffer
        ? [row(segment("/ ", COLORS.accent, true), segment(filter.buffer), segment("   esc clears the filter", COLORS.dim))]
        : []),
  ]
  const list = sandboxList(state)
  const sandbox = subject(state)
  if (!sandbox) {
    const nothing = state.sandboxes?.length
      ? "Nothing matches the filter."
      : state.profiles && !state.profiles.profiles.some((p) => !("error" in p))
        ? "No profiles yet. Press N to add one: where sandboxes run."
        : "No sandboxes yet. Press n to create one."
    return [...head, row(segment(nothing, COLORS.dim))].map((each) => line(each, inner))
  }
  const about = [
    row(segment(sandbox.name, COLORS.text, true)),
    ...sandboxDetails(state, sandbox),
    ...liveRows(state, sandbox),
    BLANK,
    heading("Actions"),
    ...actionRows(keyActions(state), null),
  ]
  const left = Math.min(64, Math.floor(inner * 0.55))
  const below = room - head.length
  if (inner >= 100) {
    return [
      ...head.map((each) => line(each, inner)),
      columns(scrolled(list.rows, list.cursor, below), clipped(about, below), left, inner - left - 2),
    ]
  }
  // Under one another: the list keeps enough rows to move in, and the details get the rest, when
  // that is enough to say anything.
  const listRoom = Math.min(list.rows.length, Math.max(3, below - 8))
  const under = below - listRoom - 1
  const stacked = under >= 4 ? [...scrolled(list.rows, list.cursor, listRoom), BLANK, ...clipped(about, under)] : scrolled(list.rows, list.cursor, below)
  return [...head, ...stacked].map((each) => line(each, inner))
}

const profilesScreen = (state: TuiState, inner: number, room: number): Row[] => {
  const list = profileList(state)
  const profile = subjectProfile(state)
  const unread = unreadText(state)
  if (!profile) return [unread ? row(segment(unread, COLORS.bad, true)) : row(segment("The configuration has no profiles. Press N to add one.", COLORS.dim))]
  const about = [
    row(segment(profile.name, COLORS.text, true)),
    ...profileDetails(state, profile, inner),
    BLANK,
    heading("Actions"),
    ...actionRows(keyActions(state), null),
  ]
  const listRoom = Math.min(list.rows.length, Math.max(3, room - 8))
  const under = room - listRoom - 1
  return under >= 4 ? [...scrolled(list.rows, list.cursor, listRoom), BLANK, ...clipped(about, under)] : scrolled(list.rows, list.cursor, room)
}

/** Inside the border: the summary line and a row of air under it, then the screen. */
const bodyRoom = (height: number) => Math.max(0, height - 4)

/**
 * Keys scroll without knowing the terminal's size, so they can ask for more than there is. This
 * brings what they asked for back within what a terminal of this size can show.
 */
export const boundScroll = (state: TuiState, width: number, height: number) => {
  if (state.run) state.run.back = Math.min(state.run.back, scrollLimit(state.run, width, height))
  if (state.screen.name === "help") state.screen.top = Math.min(state.screen.top, Math.max(0, helpRows(width - 4).length - bodyRoom(height)))
}

const body = (state: TuiState, width: number, height: number) => {
  const inner = width - 4
  const room = bodyRoom(height)
  const rows = (all: Row[]) => all.slice(0, room).map((each) => line(each, inner))
  const screen = state.screen
  if (screen.name === "help") return rows(paged(helpRows(inner), screen.top, room))
  if (screen.name === "run" && state.run) return rows(runScreen(state, state.run, width, height))
  const unread = unreadText(state)
  if (!state.sandboxes) {
    return rows(unread ? [row(segment(unread, COLORS.bad, true)), row(segment("Press r to read again.", COLORS.dim))] : loadingScreen(state, inner, room))
  }
  const sandbox = subject(state)
  const profile = subjectProfile(state)
  if (screen.name === "sandbox" && sandbox) return rows(itemScreen(sandboxDetails(state, sandbox), liveRows(state, sandbox), state, inner, room))
  if (screen.name === "profile" && profile) return rows(itemScreen(profileDetails(state, profile, inner), [], state, inner, room))
  if (screen.name === "profiles") return rows(profilesScreen(state, inner, room))
  return sandboxesScreen(state, inner, room)
}

export const view = (state: TuiState, width: number, height: number) => {
  Object.assign(COLORS, PALETTES[state.theme])
  const run = state.run
  const badge =
    run && state.screen.name !== "run"
      ? run.status === "running"
        ? `   ${spinner(state.frame)} running`
        : run.status === "ok"
          ? "   ✓ last action ok"
          : "   ✗ last action failed"
      : ""
  return Box(
    { width, height, flexDirection: "column" },
    Box(
      {
        width,
        height,
        border: true,
        borderStyle: "rounded",
        borderColor: COLORS.border,
        title: title(state, width).slice(0, Math.max(0, width - 4)),
        titleColor: COLORS.accent,
        bottomTitle: footer(state, width),
        bottomTitleAlignment: "left",
        flexDirection: "column",
        paddingLeft: 1,
        paddingRight: 1,
      },
      line(
        row(
          ...summary(state),
          segment(badge, run?.status === "failed" ? COLORS.bad : COLORS.accent, true),
          segment(state.notice ? `   ${state.notice}` : "", COLORS.warn),
        ),
        width - 4,
      ),
      line(BLANK, width - 4),
      ...body(state, width, height),
    ),
    ...(state.modal ? [modalBox(state, width, height)] : []),
  )
}
