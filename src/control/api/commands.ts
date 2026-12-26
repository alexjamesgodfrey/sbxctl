/**
 * sbx's commands as operations: one for each row of the command table (src/commands.ts), and one
 * for each command a profile's plugins or providers add, made from what they say of themselves.
 *
 * A command's input is its arguments as JSON: its positionals by name (`name` for NAME), its
 * options in camelCase (`--wait-setup` is `waitSetup`), a switch as true, one given more than once
 * as a list. It runs as `sbx <words> <arguments> --json` would, through the control plane, as whoever
 * asked: so it does exactly what that command does, and answers with the document it prints.
 *
 * What each takes beyond that and what it prints are in command-docs.ts, by command name. A
 * command that is added to the table is an operation at once; one whose output is not described
 * there is refused by the lint (scripts/lint.ts).
 */
import { COMMANDS, type CommandInfo } from "../../commands.ts"
import type { PluginCommand } from "../../core/plugin.ts"
import { COMMAND_DOCS, type CommandDoc } from "./command-docs.ts"
import type { CommandDone } from "./kit.ts"
import { OpError, PROFILE_PARAM, open, type JsonSchema, type OpContext, type Operation } from "./operation.ts"

/**
 * Commands that are not operations, and why. Each is about a person at a terminal, the machine it
 * runs on, or sbx itself, and none of them is something a program asks of a control plane.
 */
export const NOT_OPERATIONS: Readonly<Record<string, string>> = {
  tui: "a screen for a person at a terminal",
  "team recover": "writes the control plane's database on its own machine, when no admin can sign in: never through the control plane, for anyone",
  "config setup": "questions for a person at a terminal",
  bridge: "serves JSON-RPC on stdin and stdout: it is another way in, not something to ask of this one",
  doorman: "a server of its own",
  serve: "this server itself",
  update: "replaces sbx itself on the machine it runs on: a person's to do",
  uninstall: "takes sbx off the machine it runs on: a person's to do",
  "skill setup": "writes into a coding agent's own configuration, which only a person asks for (AGENTS.md, rule 9)",
  "skill remove": "the same, taken out again: a person's to do",
  trust: "trusts a repo's code on the machine it runs on, which only a person decides",
  "plugin add": "installs and runs third-party plugin code on this machine, which only a person decides",
  "plugin update": "re-fetches and runs updated third-party plugin code on this machine, which only a person decides",
  "plugin rm": "changes external plugin code on this machine, which only a person decides",
  completion: "prints shell tab completion for a person's terminal",
  "completion setup": "writes shell tab completion into a person's shell startup files on this machine",
  "completion remove": "removes shell tab completion from a person's shell startup files on this machine",
}

/** Options whose value is a number, by their input key. */
const NUMERIC = new Set(["pr", "port", "timeout", "timeoutMinutes", "perHour", "lines"])
/** Options that are given once for each value. */
const REPEATED = new Set(["up --tag", "up --repo", "plan --repo", "plan --tag", "spawn --tag", "ls --tag", "profile add --set", "tag --rm", "repos --add", "repos --rm", "webhook add --event", "webhook change --event"])
/** Options a command is always run with through here, and so not part of its input: nothing is opened on the server. */
const ALWAYS = new Set(["--no-open", "--json"])

const camel = (option: string) => option.replace(/^-+/, "").replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())
/** A positional's input name: NAME is name, SECTION.KEY is key. */
const positionalKey = (token: string) => {
  const bare = token.replace(/[[\]]/g, "").replace(/\.\.\.$/, "")
  if (bare === "SECTION.KEY") return "key"
  if (bare === "KEY=VALUE") return "set"
  return bare.toLowerCase().replace(/[^a-z0-9]+/g, "_")
}

/** How a value of the input becomes words of the command line. */
type Emit = (value: unknown, words: string[], stdin: { text?: string }) => void

export interface Param {
  readonly key: string
  readonly schema: JsonSchema
  readonly required: boolean
  readonly positional: boolean
  readonly emit: Emit
}

const text = (value: unknown) => (typeof value === "string" ? value : typeof value === "number" || typeof value === "boolean" ? String(value) : JSON.stringify(value))
const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : value === undefined || value === null ? [] : [value])

/** A usage line's pieces: `[--cron "M H DOM MON DOW"]` and `[--tag KEY[=VALUE]]` are one each. */
export const usageTokens = (args: string): string[] => [...args.matchAll(/\[(?:[^[\]]|\[[^\]]*\])*\]|"[^"]*"|\S+/g)].map((found) => found[0])

/** What a command of the table takes, as parameters, from its usage line and its docs. */
export const paramsOf = (info: Pick<CommandInfo, "name" | "args">, doc: CommandDoc | undefined): Param[] => {
  const about = doc?.params ?? {}
  const params: Param[] = []
  const tokens = usageTokens(info.args)
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!
    // `[--event EVENT]...`: that it is given again is said by REPEATED.
    if (token === "|" || token === "...") continue
    if (token === "--") {
      // What follows is a command line of its own: `run NAME -- COMMAND...`.
      params.push({
        key: "command",
        schema: { anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }], description: about.command ?? "the command: one string is run by the sandbox's shell (`bash -lc`), a list is the program and its arguments" },
        required: true,
        positional: true,
        emit: (value, words) => words.push("--", ...(Array.isArray(value) ? value.map(text) : ["bash", "-lc", text(value)])),
      })
      i++
      continue
    }
    const option = /^\[?(--?[A-Za-z][A-Za-z0-9-]*)(?: ("[^"]*"|[^\]\s]+(?:\[[^\]]*\])?))?\]?$/.exec(token)
    if (option && token.replace(/^\[/, "").startsWith("-")) {
      const flag = option[1]!
      if (ALWAYS.has(flag)) continue
      // One that must be given is written out of brackets, its value next to it: `--into NAME`.
      const required = !token.startsWith("[") && option[2] === undefined && /^[A-Z][A-Z_]*$/.test(tokens[i + 1] ?? "")
      if (required) i++
      const placeholder = (required ? tokens[i] : option[2])?.replace(/"/g, "")
      const key = flag === "-n" ? "lines" : camel(flag)
      const repeated = REPEATED.has(`${info.name} ${flag}`)
      const enumMatch = placeholder && /^[a-z]+(\|[a-z]+)+$/.test(placeholder) ? placeholder.split("|") : undefined
      const base: JsonSchema = placeholder === undefined ? { type: "boolean" } : NUMERIC.has(key) ? { type: "integer" } : enumMatch ? { type: "string", enum: enumMatch } : { type: "string" }
      const description = about[key] ?? (placeholder === undefined ? `${flag}` : `${flag} ${placeholder}`)
      params.push({
        key,
        // Given more than once: one value, or a list of them.
        schema: repeated ? { anyOf: [base, { type: "array", items: base }], description } : { ...base, description },
        required,
        positional: false,
        emit: (value, words) => {
          if (placeholder === undefined) {
            if (value === true) words.push(flag)
            return
          }
          // As `--flag=value`, so that a value that starts with a dash is not read as an option.
          for (const one of repeated ? listOf(value) : [value]) words.push(...(flag.startsWith("--") ? [`${flag}=${text(one)}`] : [flag, text(one)]))
        },
      })
      continue
    }
    // A positional.
    const optional = token.startsWith("[")
    const many = token.endsWith("...") || token.endsWith("...]")
    const key = positionalKey(token)
    if (key === "more") {
      // `rm NAME [MORE...]`: the names are one list.
      const name = params.find((one) => one.key === "name")
      if (name) {
        params.splice(params.indexOf(name), 1, {
          key: "names",
          schema: { type: "array", items: { type: "string" }, minItems: 1, description: about.names ?? "the sandboxes, by name" },
          required: true,
          positional: true,
          emit: (value, words) => words.push(...listOf(value).map(text)),
        })
      }
      continue
    }
    if (key === "set") {
      // `tag NAME [KEY=VALUE...]`: the tags to set, as an object.
      params.push({
        key: "set",
        schema: { type: "object", additionalProperties: { type: "string" }, description: about.set ?? "tags to set, KEY: VALUE" },
        required: false,
        positional: true,
        emit: (value, words) => {
          if (value && typeof value === "object" && !Array.isArray(value)) for (const [k, v] of Object.entries(value)) words.push(`${k}=${text(v)}`)
        },
      })
      continue
    }
    params.push({
      key: many ? `${key}s` : key,
      schema: many ? { type: "array", items: { type: "string" }, description: about[`${key}s`] ?? `${key}s` } : { type: "string", description: about[key] ?? key },
      required: !optional && !(many && info.name === "preview rm"),
      positional: true,
      emit: (value, words) => {
        for (const one of listOf(value)) words.push(text(one))
      },
    })
  }
  // What a doc adds: input that goes on stdin (a secret's values, a profile's settings).
  for (const [key, extra] of Object.entries(doc?.stdin ?? {})) {
    const at = params.findIndex((one) => one.key === key)
    const param: Param = { key, schema: extra.schema, required: extra.required ?? false, positional: false, emit: extra.emit }
    if (at >= 0) params.splice(at, 1, param)
    else params.push(param)
  }
  for (const key of doc?.drop ?? []) {
    const at = params.findIndex((one) => one.key === key)
    if (at >= 0) params.splice(at, 1)
  }
  return params
}

/** The input schema of a command made of its parameters, with `profile` first. */
export const inputOf = (params: ReadonlyArray<Param>, withProfile: boolean): JsonSchema => ({
  type: "object",
  properties: {
    ...(withProfile ? { profile: PROFILE_PARAM } : {}),
    ...Object.fromEntries(params.map((param) => [param.key, param.schema])),
  },
  ...(params.some((param) => param.required) ? { required: params.filter((param) => param.required).map((param) => param.key) } : {}),
  additionalProperties: false,
})

/** The words after `sbx` for an input, and what goes on its stdin. */
export const argvOf = (words: ReadonlyArray<string>, params: ReadonlyArray<Param>, input: Record<string, unknown>, json: boolean, always: ReadonlyArray<string> = []): { argv: string[]; stdin?: string } => {
  const known = new Set(["profile", ...params.map((param) => param.key)])
  const unknown = Object.keys(input).filter((key) => !known.has(key))
  if (unknown.length) throw new OpError(400, `${words.join(" ")} takes no ${unknown.map((key) => `"${key}"`).join(", ")}: it takes ${[...known].join(", ")}`)
  const positional: string[] = []
  const options: string[] = []
  const rest: string[] = []
  const stdin: { text?: string } = {}
  for (const param of params) {
    const value = input[param.key]
    if (value === undefined || value === null) {
      if (param.required) throw new OpError(400, `${words.join(" ")} needs "${param.key}"`)
      continue
    }
    const out: string[] = []
    param.emit(value, out, stdin)
    if (out[0] === "--") rest.push(...out)
    else (param.positional ? positional : options).push(...out)
  }
  return { argv: [...words, ...positional, ...options, ...always, ...(json ? ["--json"] : []), ...rest], ...(stdin.text !== undefined ? { stdin: stdin.text } : {}) }
}

/** What a command that prints no JSON answers with. */
const PRINTED: JsonSchema = open({ exit: { type: "integer", description: "its exit status" }, output: { type: "string", description: "what it printed" }, stderr: { type: "string", description: "what it said on stderr, when anything" } }, ["exit", "output"])

/** What a command gives back: its document, made an object (MCP's structured content is one). */
export const resultOf = (name: string, done: CommandDone, json: boolean): Record<string, unknown> => {
  if (json && done.document !== null && done.document !== undefined) return typeof done.document === "object" && !Array.isArray(done.document) ? (done.document as Record<string, unknown>) : { result: done.document }
  return { exit: done.exit, output: done.stdout, ...(done.stderr.trim() ? { stderr: done.stderr } : {}) }
}

/** What a command said went wrong: its last line without `sbx: `. */
export const failureOf = (words: string, done: CommandDone) => done.stderr.trim().split("\n").filter(Boolean).pop()?.replace(/^sbx(ctl)?: /, "") || `sbx ${words} failed (exit ${done.exit})`

/** The status a failed command's answer is given: refused (403), rate/limit (429), not there (404), or what was asked (400). */
const statusOf = (said: string, exit: number) =>
  exit === 1 || exit === 2
    ? /child_limit_reached/.test(said)
      ? 429
      : /only an admin|only they|is not yours|may not|depth_limit_reached/.test(said)
        ? 403
        : 400
    : 502

/** Commands about one profile, NAME: run in that profile unless another is named, as its HTTP route does. */
const IN_NAMED = new Set(["profile settings", "profile set", "profile unset", "profile history", "profile rm", "profile rename", "profile show", "profile default"])

const runCommand = (words: ReadonlyArray<string>, params: ReadonlyArray<Param>, json: boolean, always: ReadonlyArray<string>, tolerate?: (done: CommandDone) => boolean) => async (ctx: OpContext, input: Record<string, unknown>) => {
  const { argv, stdin } = argvOf(words, params, input, json, always)
  const named = typeof input.profile === "string" && input.profile ? input.profile : IN_NAMED.has(words.join(" ")) && typeof input.name === "string" && input.name ? input.name : undefined
  const done = await ctx.kit.command(ctx, named, argv, stdin)
  if (done.exit !== 0 && !tolerate?.(done)) {
    const said = failureOf(words.join(" "), done)
    throw new OpError(statusOf(said, done.exit), said)
  }
  return resultOf(words.join(" "), done, json)
}

/** A list's name: names, queries. */
const plural = (word: string) => (/[^aeiou]y$/.test(word) ? `${word.slice(0, -1)}ies` : `${word}s`)

/** Snake case for a command's words: "profile set" is profile_set. */
export const opName = (words: string) => words.replace(/[^A-Za-z0-9]+/g, "_").toLowerCase()

/** The operations of the command table. */
export const commandOperations = (): Operation[] =>
  COMMANDS.filter((info) => !(info.name in NOT_OPERATIONS)).map((info) => {
    const doc = COMMAND_DOCS[info.name]
    const params = paramsOf(info, doc)
    const json = info.json !== "no"
    const always = info.args.includes("--no-open") ? ["--no-open"] : []
    const effect = doc?.effect ?? (info.effect === "read" ? "read" : "change")
    return {
      name: opName(info.name),
      title: doc?.title ?? info.summary,
      description: `\`sbx ${info.name}\`: ${info.summary}.${doc?.more ? ` ${doc.more}` : ""}`,
      group: info.group === "agents" || info.group === "elsewhere" ? "control" : info.group,
      input: inputOf(params, true),
      output: doc?.output ?? (json ? { type: "object" } : PRINTED),
      effect,
      ...(doc?.idempotent !== undefined ? { idempotent: doc.idempotent } : effect === "read" ? { idempotent: true } : {}),
      ...(doc?.openWorld !== undefined ? { openWorld: doc.openWorld } : {}),
      ...(doc?.long ? { long: true } : {}),
      ...(doc?.list ? { list: doc.list } : {}),
      // What is about the machine it runs on is not run for someone signed in to a control plane.
      ...(info.control === "local" ? { localOnly: true } : {}),
      run: runCommand(info.name.split(" "), params, json, always, doc?.tolerate),
    } satisfies Operation
  })

/** The operations a profile's plugins and providers add (those a control plane runs for people), by name. */
export const pluginOperations = (commands: ReadonlyArray<{ readonly plugin: string; readonly command: PluginCommand; readonly profiles: ReadonlyArray<string> }>): Operation[] => {
  const made = new Map<string, Operation>()
  for (const { plugin, command, profiles } of commands) {
    // Only what a control plane runs for people (`remote`): the rest is about the machine it is
    // typed on (an ssh session, a local key), anywhere.
    if (command.internal || !command.remote || command.name.split(" ").some((word) => word.startsWith("_"))) continue
    const name = opName(command.name)
    const seen = made.get(name)
    if (seen) {
      // The same command in more profiles: one operation, for all of them.
      made.set(name, { ...seen, profiles: [...new Set([...(seen.profiles ?? []), ...profiles])] })
      continue
    }
    const positionals = usageTokens(command.positionals ?? "")
    const params: Param[] = [
      ...positionals.map((token): Param => {
        const optional = token.startsWith("[")
        const many = token.includes("...")
        const key = many ? plural(positionalKey(token)) : positionalKey(token)
        const about = command.positionalsAbout?.[token.replace(/[[\].]/g, "")] ?? key
        return {
          key,
          schema: many ? { type: "array", items: { type: "string" }, description: about } : { type: "string", description: about },
          required: !optional,
          positional: true,
          emit: (value, words) => words.push(...listOf(value).map(text)),
        }
      }),
      ...Object.entries(command.options ?? {})
        .filter(([option]) => option !== "json")
        .map(([option, spec]): Param => {
          const key = camel(option)
          const base: JsonSchema = spec.type === "boolean" ? { type: "boolean" } : { type: "string" }
          return {
            key,
            schema: spec.multiple ? { type: "array", items: base, ...(spec.description ? { description: spec.description } : {}) } : { ...base, ...(spec.description ? { description: spec.description } : {}) },
            required: false,
            positional: false,
            emit: (value, words) => {
              if (spec.type === "boolean") {
                if (value === true) words.push(`--${option}`)
                return
              }
              for (const one of spec.multiple ? listOf(value) : [value]) words.push(`--${option}=${text(one)}`)
            },
          }
        }),
      ...(command.takesProvider
        ? [
            {
              key: "provider",
              schema: { type: "string", description: "which of the profile's providers to run on, when the profile has several (without it: the profile's default provider)" },
              required: false,
              positional: false,
              emit: (value: unknown, words: string[]) => {
                words.push(`--provider=${text(value)}`)
              },
            } satisfies Param,
          ]
        : []),
    ]
    const json = Boolean(command.options?.json)
    made.set(name, {
      name,
      title: command.summary,
      description: `\`sbx ${command.name}\` (the ${plugin} plugin's): ${command.summary}.`,
      group: plugin,
      input: inputOf(params, true),
      output: json ? (command.output ?? { type: "object" }) : PRINTED,
      ...(json && command.list && command.output ? { list: command.list } : {}),
      ...(command.long ? { long: true } : {}),
      effect: /^(ls|list|show|search|status|get|read|find|whoami)$|\b(ls|search|status|show)$/.test(command.name) ? "read" : "change",
      openWorld: true,
      profiles: [...profiles],
      run: runCommand(command.name.split(" "), params, json, []),
    })
  }
  return [...made.values()]
}
