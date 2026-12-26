/** Shared argv splitting and command option rules for CLI entrypoints. */

export interface ParsedCliArgv {
  profile?: string
  /** `--provider`: which of the profile's sandbox providers, for what is not an existing sandbox. */
  provider?: string
  command?: string
  rest: string[]
}

/** The commands with an `ls` of their own: `sbx profile list` is `sbx profile ls`. */
const LISTS = new Set(["profile", "preview", "plugin", "webhook", "team"])

/** Another tool's word for a command that only reads or runs, taken as the command. One that removes is never guessed at. */
const sameAs = (command: string | undefined, rest: string[]): string | undefined => {
  if (command === "list") return "ls"
  if (command === "exec") return "run"
  if (command === "profiles") {
    rest.unshift("ls")
    return "profile"
  }
  if (command && LISTS.has(command) && rest[0] === "list") rest[0] = "ls"
  return command
}

/** `-p/--profile` and `--provider` are accepted before or after the command, up to a `--`. */
export const splitCliArgv = (argv: ReadonlyArray<string>): ParsedCliArgv => {
  const rest: string[] = []
  let profile: string | undefined
  let provider: string | undefined
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--") {
      rest.push(...argv.slice(i))
      break
    }
    if (arg === "-p" || arg === "--profile") profile = argv[++i]
    else if (arg.startsWith("--profile=")) profile = arg.slice("--profile=".length)
    else if (arg === "--provider") provider = argv[++i] ?? ""
    else if (arg.startsWith("--provider=")) provider = arg.slice("--provider=".length)
    else rest.push(arg)
  }
  const [typed, ...more] = rest
  const command = sameAs(typed, more)
  return { ...(profile ? { profile } : {}), ...(provider !== undefined ? { provider } : {}), ...(command ? { command } : {}), rest: more }
}

// Not about one provider of a profile: `--provider` given to one of these is refused, never passed over.
export const NO_PROVIDER = new Set([
  "skill",
  "version",
  "--version",
  "tui",
  "trust",
  "config",
  "commands",
  "ls",
  "profile",
  "plugin",
  "doorman",
  "serve",
  "login",
  "logout",
  "whoami",
  "state",
  "uninstall",
  "update",
  "completion",
  "bridge",
  "team",
  "welcome",
])
