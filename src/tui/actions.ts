/**
 * What the TUI can do, as data: each action says what it is, which `sbx` command line it runs and
 * what to ask first. Running one is always the same thing (spawn that command, show its output),
 * so nothing here runs anything, and a test can read off the exact arguments.
 */
import { PROFILE_NAME_RULE, PROFILE_RE } from "../core/names.ts"
import { type Field, NEW_PLUGINS, NEW_PROVIDERS } from "../core/new-profile.ts"
import type { Sandbox } from "../core/state.ts"
import { parseTag, tagKey, tagsLine, tagsOf } from "../core/tags.ts"
import type { ProfileInfo, Profiles } from "./state.ts"

/** `yes`: a Yes/No choice, Yes first, so enter runs it. `destructive` shows it in the warning
 * colour: for what can't be undone. */
export type Confirm = { kind: "none" } | { kind: "yes"; destructive?: boolean }

export interface Choice {
  value: string
  label: string
}

export interface Ask {
  label: string
  /** What an answer is, as a noun phrase: shown under the prompt and in "That is not ...". */
  hint: string
  pattern: RegExp
  /** A reason to turn down an answer the pattern allows. */
  refuse?: (value: string) => string | undefined
  /** Pick one instead of typing; `selected` is the value the cursor starts on. A function: what
   * there is to pick from depends on the answers before it. */
  choices?: Choices | ((answers: string[]) => Choices | undefined)
  /** What the prompt opens with, given the answers before it. */
  prefill?: (answers: string[]) => string
  /** Its answer when the answers before it leave nothing to ask: the question is then not put. */
  given?: (answers: string[]) => string | undefined
}

export interface Choices {
  options: Choice[]
  selected: string
  /** Several are taken, not one: these start checked, space checks or unchecks the one under the
   * cursor, and the answer is the checked values, comma-separated, in the options' order. */
  checked?: ReadonlyArray<string>
}

export const choicesOf = (ask: Ask | undefined, answers: string[]): Choices | undefined =>
  typeof ask?.choices === "function" ? ask.choices(answers) : ask?.choices

export interface Action {
  /** Also its short name in the footer's key hints. */
  id: string
  /** The single key that starts it. */
  key: string
  label: string
  /** Over its prompts and its output: the label with what it acts on. */
  title: string
  effect: string
  /** What it does once the answers so far are known, over its prompts; `effect` until then. */
  effectFor?: (answers: string[]) => string
  confirm: Confirm
  asks?: Ask[]
  /** The CLI's arguments, without the program. */
  command: (answers: string[]) => string[]
  /** The same without the CLI's safety check, offered when the CLI refuses this one. */
  forced?: Action
  /** The sandbox it makes, for the cursor to land on once it is there. */
  creates?: (answers: string[]) => string
  /** The same for a profile it makes. */
  createsProfile?: (answers: string[]) => string
}

/** The CLI's own rule for sandbox names (core/engine.ts). */
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/

const on = (subject: string, action: Omit<Action, "title">): Action => ({
  ...action,
  title: `${action.label.replace(/…$/, "")} · ${subject}`,
})

/** Tags as typed into one prompt: `KEY=VALUE` sets one, `-KEY` takes one away. */
const typedTags = (text: string) => {
  const words = text.split(/\s+/).filter(Boolean)
  return { set: words.filter((word) => !word.startsWith("-")), remove: words.filter((word) => word.startsWith("-")).map((word) => word.slice(1)) }
}
/** Why what was typed is not that, in the CLI's own words; `removing`: `-KEY` is allowed. */
const refuseTags = (removing: boolean) => (text: string) => {
  const { set, remove } = typedTags(text)
  try {
    set.forEach(parseTag)
    if (remove.length && !removing) throw new Error("a new sandbox has no tags to take away")
    remove.forEach(tagKey)
  } catch (cause) {
    const said = cause instanceof Error ? cause.message : String(cause)
    return `${said[0]!.toUpperCase()}${said.slice(1).replace(/ \(to take a tag away: --rm (.*)\)$/, removing ? " (to take a tag away: -$1)" : "")}.`
  }
  return undefined
}

const tag = (sandbox: Sandbox): Action => {
  const has = tagsLine(tagsOf(sandbox.plugins.core?.tags))
  return on(sandbox.name, {
    id: "tags",
    key: "m",
    label: "Tags…",
    effect: `Notes something on ${sandbox.name} as tags, or takes tags away; the others stay. ${has ? `It has: ${has}.` : "It has none."} Wakes nothing; in a shared profile the tags are everyone's.`,
    confirm: { kind: "yes" },
    asks: [
      {
        label: "Tags",
        hint: "tags to set as KEY=VALUE and to take away as -KEY, separated by spaces",
        pattern: /\S/,
        refuse: refuseTags(true),
      },
    ],
    command: ([text]) => {
      const { set, remove } = typedTags(text ?? "")
      return ["tag", sandbox.name, ...set, ...remove.flatMap((key) => ["--rm", key])]
    },
  })
}

/** What a first boot does: the repos it clones, and T3 only when the profile has it. Its
 * plugins, when they are known, are named. */
const firstBoot = (repos: ReadonlyArray<string>, plugins: ReadonlyArray<string> | undefined) =>
  [
    "builds its image",
    repos.length ? `clones ${repos.join(", ")}` : "clones no repo",
    ...(plugins?.includes("t3") ? ["starts T3 and pairs with T3 Code"] : []),
  ].join(", ") + (plugins ? `. Its profile's plugins: ${plugins.join(", ") || "none"}` : "")

const wake = (sandbox: Sandbox, plugins: ReadonlyArray<string> | undefined): Action =>
  on(sandbox.name, {
    id: "wake",
    key: "w",
    ...(sandbox.status === "asleep"
      ? {
          label: "Wake",
          effect: `Wakes ${sandbox.name} from its latest snapshot, at the same address, with the same pairing and threads. It is billed while awake, and sleeps again once it is idle.`,
        }
      : sandbox.status === "new"
        ? {
            label: "Boot",
            effect: `Boots ${sandbox.name} for the first time: ${firstBoot(sandbox.repo ? [sandbox.repo] : [], plugins)}. It is billed while awake.`,
          }
        : {
            label: "Create again",
            effect: `${sandbox.name}'s instance stopped without leaving a snapshot, so what was only in it is gone. Boots it from a fresh image, as on a first boot.`,
          }),
    confirm: { kind: "yes" },
    command: () => ["up", sandbox.name],
  })

const whileAwake = (sandbox: Sandbox): Action[] => [
  on(sandbox.name, {
    id: "sleep",
    key: "s",
    label: "Sleep",
    effect: `Copies ${sandbox.name}'s thread transcripts to this machine, stops what runs in it, snapshots its filesystem and shuts it down. Whatever an agent is doing in it stops too.`,
    confirm: { kind: "yes" },
    command: () => ["sleep", sandbox.name],
  }),
  on(sandbox.name, {
    id: "pair",
    key: "p",
    label: "Connect this machine's apps again",
    effect: `Adds ${sandbox.name} to this machine's apps again (T3 Code's pairing, Rex's host list), as on its first \`sbx up\` here.`,
    confirm: { kind: "yes" },
    command: () => ["pair", sandbox.name],
  }),
  on(sandbox.name, {
    id: "setup",
    key: "t",
    label: "Run the setup scripts again",
    effect: `Uploads the profile's and the repo's setup scripts as they are now and runs them in ${sandbox.name}, as every boot does.`,
    confirm: { kind: "yes" },
    command: () => ["setup", sandbox.name],
  }),
  on(sandbox.name, {
    id: "logs",
    key: "l",
    label: "Logs",
    effect: `Reads the end of ${sandbox.name}'s boot, T3 and network logs. Changes nothing.`,
    confirm: { kind: "none" },
    command: () => ["logs", sandbox.name],
  }),
  on(sandbox.name, {
    id: "activity",
    key: "u",
    label: "Activity",
    effect: `Shows what is in use in ${sandbox.name} (agents, threads, terminals) and whether it would sleep now. Changes nothing.`,
    confirm: { kind: "none" },
    command: () => ["activity", sandbox.name],
  }),
]

const forceRemove = (name: string): Action =>
  on(name, {
    id: "force",
    key: "f",
    label: "Remove without checking T3…",
    effect: `Deletes ${name} without looking for unarchived threads. Any it still has stay in T3 Code's sidebar under an environment that is gone, where they can no longer be archived.`,
    confirm: { kind: "yes", destructive: true },
    command: () => ["rm", "--force", name],
  })

/** What can be done to a sandbox as it is now: nothing that its status rules out. */
/** `plugins`: its profile's, when that profile resolves, for what a first boot starts. */
export const sandboxActions = (sandbox: Sandbox, plugins?: ReadonlyArray<string>): Action[] => [
  ...(sandbox.status === "awake" ? whileAwake(sandbox) : [wake(sandbox, plugins)]),
  on(sandbox.name, {
    id: "plan",
    key: "a",
    label: "Plan",
    effect: `Shows what ${sandbox.name} would be made of: image, environment, egress rules and boot steps. Creates nothing.`,
    confirm: { kind: "none" },
    command: () => ["plan", sandbox.name],
  }),
  tag(sandbox),
  on(sandbox.name, {
    id: "remove",
    key: "x",
    label: "Remove…",
    effect: `Deletes ${sandbox.name}: its running instance, its snapshots and what its plugins registered for it. Thread transcripts stay on this machine. sbx refuses while T3 may still list unarchived threads.`,
    confirm: { kind: "yes", destructive: true },
    command: () => ["rm", sandbox.name],
    forced: forceRemove(sandbox.name),
  }),
]

/** Turning one of the on/off settings that are yours to change, in your own config.toml. */
const changeSetting = (profile: ProfileInfo): Action[] => {
  const switches = "error" in profile ? [] : (profile.switches ?? [])
  if (!switches.length) return []
  const now = (key: string) => switches.find((s) => s.key === key)?.value
  return [
    on(profile.name, {
      id: "change",
      key: "e",
      label: "Change a setting of yours…",
      effect: `Turns one of ${profile.name}'s on/off settings that are yours to change, in your own config.toml: only for you, on this machine.${"fromRepo" in profile && profile.fromRepo ? " What shapes its sandboxes is the repo's." : ""}`,
      confirm: { kind: "yes" },
      asks: [
        {
          label: "Setting",
          hint: "the setting to turn",
          pattern: /./,
          choices: { options: switches.map((s) => ({ value: s.key, label: `${s.key}  ${s.value ? "on" : "off"} → ${s.value ? "off" : "on"}` })), selected: switches[0]!.key },
        },
      ],
      command: ([key]) => ["profile", "set", profile.name, key!, String(!now(key!))],
    }),
  ]
}

/** Renaming or removing one of yours: not a repo's, which only that repo's config can change. */
const removeProfile = (profile: ProfileInfo): Action[] =>
  "fromRepo" in profile && profile.fromRepo
    ? []
    : [
        on(profile.name, {
          id: "rename",
          key: "R",
          label: "Rename profile…",
          effect: `Gives ${profile.name} another name in your config.toml (keeping a copy of the file); your default and the repos you trusted on it follow. Refused while it has sandboxes. What it set up with its provider or cloud accounts keeps its name.`,
          confirm: { kind: "yes" },
          asks: [{ label: "New name", hint: `a new profile name: ${PROFILE_NAME_RULE}`, pattern: PROFILE_RE, refuse: (name) => (name === profile.name ? `${name} is its name already.` : undefined) }],
          command: ([to]) => ["profile", "rename", profile.name, to!],
        }),
        on(profile.name, {
          id: "remove",
          key: "x",
          label: "Remove profile…",
          effect: `Deletes ${profile.name}'s sections from your config.toml (keeping a copy of the file) and its folder of setup scripts and certificates. Refused while it has sandboxes. What it set up with its provider or cloud accounts stays.`,
          confirm: { kind: "yes", destructive: true },
          command: () => ["profile", "rm", profile.name],
        }),
      ]

/** For a profile that does not resolve only its removal: every other command would fail the same way. */
export const profileActions = (profile: ProfileInfo): Action[] =>
  "error" in profile
    ? removeProfile(profile)
    : [
        on(profile.name, {
          id: "doctor",
          key: "d",
          label: "Doctor",
          effect: `Checks that ${profile.name} is ready: the provider's credentials and what each plugin needs. Changes nothing.`,
          confirm: { kind: "none" },
          command: () => ["doctor", "-p", profile.name],
        }),
        on(profile.name, {
          id: "settings",
          key: "c",
          label: "Settings",
          effect: `Lists every setting of ${profile.name}: its value, where it comes from (the default, the repo, yours), and which ones are yours to change. Changes nothing.`,
          confirm: { kind: "none" },
          command: () => ["profile", "settings", profile.name],
        }),
        ...changeSetting(profile),
        ...removeProfile(profile),
      ]

/** Creating a sandbox, when some profile could hold it. `taken` are the names in use. */
export const newSandbox = (profiles: Profiles, taken: ReadonlyArray<string>): Action | undefined => {
  const usable = profiles.profiles.flatMap((profile) => ("error" in profile ? [] : [profile]))
  const first = usable.find((profile) => profile.name === profiles.defaultProfile) ?? usable[0]
  if (!first) return undefined
  const providers = (profile: string | undefined) => usable.find((p) => p.name === profile)?.providers ?? []
  // Before a profile is chosen: whether any of them would be asked which provider.
  const several = usable.some((p) => p.providers.length > 1)
  // Before it is chosen, the one the cursor starts on.
  const chosen = (profile: string | undefined) => usable.find((p) => p.name === profile) ?? first
  // What is typed, else the profile's own (also before the question is put).
  const repos = (profile: string | undefined, typed: string | undefined) => (typed?.trim() || chosen(profile).defaultRepo || "").split(/\s+/).filter(Boolean)
  const effectFor = ([, profile, , typed]: string[]) =>
    `Creates a sandbox in ${chosen(profile).name} and boots it: ${firstBoot(repos(profile, typed), chosen(profile).plugins)}. It is billed while awake.`
  return {
    id: "new",
    key: "n",
    label: "New sandbox…",
    title: "New sandbox",
    effect: effectFor([]),
    effectFor,
    confirm: { kind: "yes" },
    asks: [
      {
        label: "Name",
        hint: "a new name: lowercase letters, digits and dashes, 31 at most",
        pattern: NAME_RE,
        refuse: (name) => (taken.includes(name) ? `${name} already exists: choose another name.` : undefined),
      },
      {
        label: "Profile",
        hint: "the work context it belongs to: its provider, credentials and network",
        pattern: /./,
        choices: {
          options: usable.map((profile) => ({
            value: profile.name,
            label: `${profile.name}  ${profile.provider}${profile.name === profiles.defaultProfile ? " · default" : ""}`,
          })),
          selected: first.name,
        },
      },
      {
        // Only for a profile that has more than one, and then they are the ones its configuration names.
        label: "Provider",
        hint: "where it runs, and stays: a sandbox is not moved to another provider later",
        pattern: /./,
        choices: ([, profile]) => ({
          options: providers(profile).map((provider, i) => ({ value: provider.name, label: `${provider.name}  ${provider.description}${i === 0 ? " · default" : ""}` })),
          selected: providers(profile)[0]?.name ?? "",
        }),
        given: ([, profile]) => ((profile === undefined ? several : providers(profile).length > 1) ? undefined : ""),
      },
      {
        label: "Repos",
        hint: "owner/name or a git URL; empty takes the profile's own repo, or none. More, separated by spaces, are cloned next to the first",
        pattern: /^.*$/,
        prefill: ([, profile]) => usable.find((p) => p.name === profile)?.defaultRepo ?? "",
      },
      {
        label: "Branch",
        hint: "a branch to check out; empty takes the repo's default",
        pattern: /^\S*$/,
        // No repo, no branch.
        given: ([, profile, , typed]) => (repos(profile, typed).length ? undefined : ""),
      },
      {
        label: "Tags",
        hint: "tags to note on it as KEY=VALUE, separated by spaces; empty for none",
        pattern: /^.*$/,
        refuse: refuseTags(false),
      },
    ],
    command: ([name, profile, provider, repo, branch, tags]) => [
      "up",
      name!,
      "-p",
      profile!,
      ...(provider ? ["--provider", provider] : []),
      ...(repo ?? "").split(/\s+/).filter(Boolean).flatMap((one) => ["--repo", one]),
      ...(branch ? ["--branch", branch] : []),
      ...typedTags(tags ?? "").set.flatMap((one) => ["--tag", one]),
    ],
    creates: ([name]) => name!,
  }
}

/** A command as it would be typed, for showing before and while it runs. */
export const commandLine = (command: string[]) =>
  ["sbx", ...command].map((part) => (/^[\w@%+=:,./~-]+$/.test(part) ? part : `'${part}'`)).join(" ")

/**
 * A new profile of the person's own: which provider (the first unless another is picked), its
 * name, what that provider needs, and its repo; then `sbx profile add`. `found` is what this
 * machine has to pick from for a field (Modal profiles, ssh keys, AWS profiles), read only when
 * that question is put; with nothing found, the answer is typed. `said` is what the person named
 * once for every profile (their AWS sign-in): then that is the answer unless another is picked.
 */
export const newProfile = (
  taken: ReadonlyArray<string>,
  found: (field: Field) => string[] = (field) => field.found(),
  said: (field: Field) => string | undefined = (field) => field.yours?.(),
): Action => {
  const fields = NEW_PROVIDERS.flatMap((provider) => provider.fields.map((field) => ({ provider: provider.id, field })))
  return {
    id: "new profile",
    key: "N",
    label: "New profile…",
    title: "New profile",
    effect: "Adds a profile of your own to your config.toml (keeping a copy of the file): where its sandboxes run, the credentials they are made with, and the plugins they have. Creates nothing with the provider; doctor then says what it still needs.",
    confirm: { kind: "yes" },
    asks: [
      {
        label: "Provider",
        hint: "where its sandboxes run",
        pattern: /./,
        choices: { options: NEW_PROVIDERS.map((p, i) => ({ value: p.id, label: `${p.label}  ${p.about}${i === 0 ? " · default" : ""}` })), selected: NEW_PROVIDERS[0]!.id },
      },
      {
        label: "Name",
        hint: `a new profile name: ${PROFILE_NAME_RULE}`,
        pattern: PROFILE_RE,
        refuse: (name) => (taken.includes(name) ? `There is a profile called ${name} already: choose another name.` : undefined),
      },
      // Every provider's fields; those of the providers not chosen are not put.
      ...fields.map(({ provider, field }): Ask => ({
        label: field.label,
        hint: field.hint,
        pattern: field.fallback === "" ? /^\S*$/ : /^\S+$/,
        choices: () => {
          const options = found(field)
          // Said once for every profile already: that is the answer unless another is picked.
          const yours = said(field)
          if (yours) return { options: [{ value: "", label: `none: ${yours}, the one you named for every profile` }, ...options.map((value) => ({ value, label: value }))], selected: "" }
          if (!options.length) return undefined
          const empty = field.fallback === "" ? [{ value: "", label: "none: the default" }] : []
          return { options: [...options.map((value) => ({ value, label: value })), ...empty], selected: options[0]! }
        },
        prefill: () => field.fallback ?? "",
        given: ([chosen]) => (chosen === provider ? undefined : ""),
      })),
      {
        label: "Repo",
        hint: "owner/name or a git URL for its sandboxes; empty for none",
        pattern: /^\S*$/,
      },
      {
        label: "Plugins",
        hint: "what its sandboxes have; ssh, how you reach them, is always on",
        pattern: /^[\w,-]*$/,
        choices: {
          options: NEW_PLUGINS.map((plugin) => ({ value: plugin.id, label: `${plugin.id.padEnd(Math.max(...NEW_PLUGINS.map((p) => p.id.length)))}  ${plugin.about}` })),
          selected: NEW_PLUGINS[0]!.id,
          checked: NEW_PLUGINS.filter((plugin) => plugin.on).map((plugin) => plugin.id),
        },
      },
    ],
    command: ([provider, name, ...rest]) => {
      const [repo, plugins] = rest.slice(-2)
      const flags = fields.flatMap(({ provider: of, field }, i) => (of === provider && rest[i] ? [`--${field.flag}`, rest[i]!] : []))
      return ["profile", "add", name!, "--provider", provider!, ...flags, ...(repo ? ["--repo", repo] : []), "--plugins", plugins ?? ""]
    },
    createsProfile: ([, name]) => name!,
  }
}
