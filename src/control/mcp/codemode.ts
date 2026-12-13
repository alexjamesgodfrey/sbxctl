/**
 * Code mode, which a client asks for (`/mcp?mode=code`): the whole API in two tools, as Cloudflare's
 * own MCP server does it, for a client without code of its own. `search` finds
 * operations by what they are for and gives each as a TypeScript signature; `execute` runs a short
 * JavaScript program that calls them as `await sbx.<name>(input)`, so that a model chains several
 * calls, loops and filters in one step, and only what the program returns comes back to it.
 *
 * The program runs in QuickJS compiled to WebAssembly, in this process: it has no network, no
 * files, no timers and no way out but `sbx.*`, each call of which is an operation run as the person
 * who asked, exactly as the same tool call would be (its own checks, its own scope). It is stopped
 * when it computes for too long without waiting on a call, uses too much memory, makes too many
 * calls, or whoever asked goes away.
 */
import type { JsonSchema, Operation } from "../api/operation.ts"
import { validate } from "./schema.ts"

// ------------------------------------------------------------------ TypeScript, from JSON Schema

const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const comment = (text: unknown, indent: string) => (typeof text === "string" && text ? `${indent}/** ${text.replace(/\*\//g, "* /").replace(/\s+/g, " ").trim()} */\n` : "")

/** A JSON Schema as a TypeScript type, with each property's description as its doc comment. */
export const typeOf = (schema: JsonSchema | undefined, indent = "", depth = 0): string => {
  if (!schema || typeof schema !== "object" || depth > 6) return "unknown"
  const s = schema as Record<string, unknown>
  if (Array.isArray(s.enum)) return s.enum.map((value) => JSON.stringify(value)).join(" | ")
  if (s.const !== undefined) return JSON.stringify(s.const)
  const union = (s.anyOf ?? s.oneOf) as JsonSchema[] | undefined
  if (Array.isArray(union)) return [...new Set(union.map((one) => typeOf(one, indent, depth + 1)))].join(" | ")
  const type = s.type
  if (Array.isArray(type)) return type.map((one) => typeOf({ ...s, type: one }, indent, depth + 1)).join(" | ")
  if (type === "string") return "string"
  if (type === "integer" || type === "number") return "number"
  if (type === "boolean") return "boolean"
  if (type === "null") return "null"
  if (type === "array") {
    const item = typeOf(s.items as JsonSchema | undefined, indent, depth + 1)
    return /[|&]/.test(item) && !item.startsWith("{") ? `Array<${item}>` : `${item}[]`
  }
  const properties = (s.properties ?? {}) as Record<string, JsonSchema>
  const keys = Object.keys(properties)
  const extra = s.additionalProperties
  if (!keys.length) {
    if (extra && typeof extra === "object") return `Record<string, ${typeOf(extra as JsonSchema, indent, depth + 1)}>`
    return type === "object" || extra !== undefined ? "Record<string, unknown>" : "unknown"
  }
  const required = new Set((s.required ?? []) as string[])
  const inner = `${indent}  `
  const lines = keys.map((key) => {
    const prop = properties[key]!
    return `${comment((prop as { description?: unknown }).description, inner)}${inner}${IDENT.test(key) ? key : JSON.stringify(key)}${required.has(key) ? "" : "?"}: ${typeOf(prop, inner, depth + 1)}`
  })
  // An object sbx prints may have more than it says.
  if (extra !== false && depth > 0 && s.additionalProperties !== undefined && typeof extra === "object") lines.push(`${inner}[key: string]: ${typeOf(extra as JsonSchema, inner, depth + 1)}`)
  return `{\n${lines.join("\n")}\n${indent}}`
}

/** An operation as a declaration a model reads: its doc comment and its signature. */
export const signatureOf = (op: Operation): string =>
  `${comment(`${op.description}${op.effect === "read" ? "" : op.effect === "destroy" ? " Destroys what can't be had back." : " Changes things."}`, "")}function ${op.name}(input: ${typeOf(op.input)}): Promise<${typeOf(op.output)}>`

// ------------------------------------------------------------------ search

const words = (text: string) => text.toLowerCase().split(/[^a-z0-9]+/).filter((word) => word.length > 1 && !STOP.has(word))
const STOP = new Set(["a", "an", "the", "or", "and", "of", "to", "in", "on", "for", "it", "its", "is", "be", "by", "with", "as", "at", "my", "me", "all", "one", "this", "that"])
/** What people say, as the operations say it. */
const SAME: Readonly<Record<string, string>> = { make: "create", new: "create", start: "wake", boot: "wake", resume: "wake", stop: "sleep", pause: "sleep", suspend: "sleep", delete: "rm", destroy: "rm", remove: "rm", list: "ls", exec: "run", execute: "run", command: "run", shell: "run", message: "post", messages: "post", chat: "post", member: "team", members: "team", people: "team", password: "secret", env: "secret", setting: "settings", config: "settings", schedule: "wake", cron: "wake", vm: "sandbox", sandboxes: "sandbox", box: "sandbox", machine: "sandbox", container: "sandbox", whoami: "me" }
const stem = (word: string) => (SAME[word] ?? word).replace(/(ies)$/, "y").replace(/(es|s|ing|ed)$/, "")

interface Indexed {
  readonly op: Operation
  readonly fields: ReadonlyArray<{ readonly weight: number; readonly terms: ReadonlySet<string> }>
}
const indexes = new WeakMap<ReadonlyArray<Operation>, { readonly docs: ReadonlyArray<Indexed>; readonly idf: ReadonlyMap<string, number> }>()
const indexOf = (ops: ReadonlyArray<Operation>) => {
  let index = indexes.get(ops)
  if (!index) {
    const docs = ops.map((op) => ({
      op,
      fields: [
        // A name of one word that is the word asked for is the operation itself: profile_rm is less `rm` than rm is.
        { weight: 8 / Math.sqrt(Math.max(1, op.name.split("_").length)), terms: new Set(words(op.name.replace(/_/g, " ")).map(stem)) },
        { weight: 4, terms: new Set(words(op.title).map(stem)) },
        { weight: 2, terms: new Set(words(op.group).map(stem)) },
        { weight: 1, terms: new Set([...words(op.description), ...Object.keys((op.input.properties ?? {}) as object).flatMap((key) => words(key.replace(/([A-Z])/g, " $1")))].map(stem)) },
      ],
    }))
    const count = new Map<string, number>()
    for (const doc of docs) for (const term of new Set(doc.fields.flatMap((field) => [...field.terms]))) count.set(term, (count.get(term) ?? 0) + 1)
    const idf = new Map([...count].map(([term, n]) => [term, Math.log(1 + docs.length / n)]))
    index = { docs, idf }
    indexes.set(ops, index)
  }
  return index
}

/** Operations that best match a query: each word by how rare it is, in their name, title, group, description and parameters. */
export const search = (ops: ReadonlyArray<Operation>, query: string, limit: number): Operation[] => {
  const wanted = [...new Set(words(query).map(stem))]
  if (!wanted.length) return [...ops]
  const { docs, idf } = indexOf(ops)
  const exact = query.trim().toLowerCase().replace(/\s+/g, "_")
  return docs
    .map((doc) => {
      let score = 0
      let matched = 0
      for (const term of wanted) {
        const best = Math.max(0, ...doc.fields.filter((field) => field.terms.has(term)).map((field) => field.weight))
        if (best > 0) matched++
        score += best * (idf.get(term) ?? 0)
      }
      // What says all of what was asked comes before what says some of it.
      score *= (matched / wanted.length) ** 2
      if (doc.op.name === exact) score += 100
      return { op: doc.op, score }
    })
    .filter((one) => one.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((one) => one.op)
}

// ------------------------------------------------------------------ execute

type QuickJs = typeof import("quickjs-emscripten-core")
let loaded: Promise<{ readonly core: QuickJs; readonly variant: Parameters<QuickJs["newQuickJSWASMModuleFromVariant"]>[0] }> | undefined
/**
 * A WebAssembly module of its own for each program (~25 ms): nothing one program does, even one
 * that breaks the engine, is there for the next. The code is loaded once, when code first runs.
 */
const engine = async () => {
  const { core, variant } = await (loaded ??= (async () => ({ core: await import("quickjs-emscripten-core"), variant: (await import("@jitl/quickjs-singlefile-mjs-release-sync")).default }))())
  return { module: await core.newQuickJSWASMModuleFromVariant(variant), core }
}

export interface ExecuteLimits {
  /** How long the program may compute without waiting on a call. */
  readonly cpuMs: number
  /** How long all of it may take, calls included. */
  readonly wallMs: number
  readonly memoryBytes: number
  readonly maxCalls: number
}

export const LIMITS: ExecuteLimits = { cpuMs: 5_000, wallMs: 15 * 60_000, memoryBytes: 64 * 1024 * 1024, maxCalls: 500 }

export interface Executed {
  /** What the program returned, as JSON (undefined: nothing). */
  readonly result?: unknown
  /** What it printed with console.log, in order. */
  readonly logs: string[]
  /** The calls it made, by operation, and whether each worked. */
  readonly calls: Array<{ readonly name: string; readonly ok: boolean; readonly ms: number }>
  /** Why it failed, when it did. */
  readonly error?: string
}

/** The program as a function body, or as a function itself (`async () => { ... }`). */
const wrap = (code: string) => {
  const trimmed = code.trim()
  if (/^(async\s+)?(function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(trimmed)) return `(${trimmed})()`
  return `(async () => {\n${code}\n})()`
}

/**
 * Run a program with `sbx.<name>(input)` for each operation, each call made by `call`, which runs
 * the operation (and checks its input) as the person who asked.
 */
export const execute = async (
  code: string,
  ops: ReadonlyArray<Operation>,
  call: (op: Operation, input: Record<string, unknown>) => Promise<unknown>,
  options: { readonly signal?: AbortSignal; readonly limits?: Partial<ExecuteLimits> } = {},
): Promise<Executed> => {
  const limits = { ...LIMITS, ...options.limits }
  const { module } = await engine()
  const runtime = module.newRuntime()
  runtime.setMemoryLimit(limits.memoryBytes)
  runtime.setMaxStackSize(1024 * 1024)
  const context = runtime.newContext()
  const logs: string[] = []
  const calls: Array<{ name: string; ok: boolean; ms: number }> = []
  const started = Date.now()
  let computingSince = Date.now()
  let stopped: string | undefined
  runtime.setInterruptHandler(() => {
    if (options.signal?.aborted) stopped ??= "whoever asked went away"
    else if (Date.now() - computingSince > limits.cpuMs) stopped ??= `it computed for more than ${limits.cpuMs / 1000}s without waiting on a call`
    else if (Date.now() - started > limits.wallMs) stopped ??= `it ran for more than ${limits.wallMs / 60_000} minutes`
    return stopped !== undefined
  })
  const pending = new Set<Promise<unknown>>()
  const deferreds = new Set<{ readonly alive: boolean; dispose: () => void }>()
  const byName = new Map(ops.map((op) => [op.name, op]))
  const pump = () => {
    computingSince = Date.now()
    const result = runtime.executePendingJobs()
    if (result.error) result.error.dispose()
  }
  try {
    const log = context.newFunction("__log", (...args) => {
      const line = args.map((arg) => {
        const value = context.dump(arg)
        return typeof value === "string" ? value : JSON.stringify(value)
      })
      if (logs.length < 1000) logs.push(line.join(" ").slice(0, 10_000))
    })
    context.setProp(context.global, "__log", log)
    log.dispose()
    const host = context.newFunction("__call", (nameHandle, inputHandle) => {
      const name = context.getString(nameHandle)
      const input = inputHandle ? context.dump(inputHandle) : undefined
      const deferred = context.newPromise()
      deferreds.add(deferred)
      const settle = (ok: boolean, value: unknown) => {
        deferreds.delete(deferred)
        if (!deferred.alive) return
        const handle = ok ? (value === undefined ? context.undefined : context.newString(JSON.stringify(value))) : context.newError(String(value))
        if (ok) deferred.resolve(handle)
        else deferred.reject(handle)
        if (handle.alive && handle !== context.undefined) handle.dispose()
        pump()
      }
      const op = byName.get(name)
      if (!op) settle(false, `sbx.${name} is no operation: search finds them`)
      else if (calls.length >= limits.maxCalls) settle(false, `a program makes at most ${limits.maxCalls} calls`)
      else {
        const at = Date.now()
        const args = input === undefined || input === null ? {} : input
        const problem = typeof args !== "object" || Array.isArray(args) ? "its input is an object" : validate(op.input, args, "input")
        const running = problem ? Promise.reject(new Error(`sbx.${name}: ${problem}`)) : call(op, args as Record<string, unknown>)
        const tracked = running.then(
          (value) => {
            calls.push({ name, ok: true, ms: Date.now() - at })
            settle(true, value)
          },
          (cause) => {
            calls.push({ name, ok: false, ms: Date.now() - at })
            settle(false, cause instanceof Error ? cause.message : String(cause))
          },
        )
        pending.add(tracked)
        void tracked.finally(() => pending.delete(tracked))
      }
      return deferred.handle
    })
    context.setProp(context.global, "__call", host)
    host.dispose()
    // `sbx.<name>(input)` for each operation, and a console that keeps what is logged.
    const names = JSON.stringify([...byName.keys()])
    const prelude = context.evalCode(
      `globalThis.sbx = Object.freeze(Object.fromEntries(${names}.map((name) => [name, async (input) => { const out = await __call(name, input === undefined ? undefined : JSON.parse(JSON.stringify(input))); return out === undefined ? undefined : JSON.parse(out) }])));
       globalThis.console = { log: (...a) => __log(...a), error: (...a) => __log(...a), warn: (...a) => __log(...a), info: (...a) => __log(...a) };`,
      "prelude.js",
    )
    context.unwrapResult(prelude).dispose()
    computingSince = Date.now()
    const evaluated = context.evalCode(wrap(code), "program.js")
    if (evaluated.error) {
      const error = context.dump(evaluated.error)
      evaluated.error.dispose()
      return { logs, calls, error: stopped ?? messageOf(error) }
    }
    const promise = evaluated.value
    // Wait on it while what it waits on runs here; QuickJS's own jobs run as each call settles.
    const waiting = context.resolvePromise(promise)
    pump()
    const aborted = new Promise<"aborted">((resolve) => {
      if (options.signal?.aborted) resolve("aborted")
      options.signal?.addEventListener("abort", () => resolve("aborted"), { once: true })
    })
    const timeout = new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), Math.max(0, limits.wallMs - (Date.now() - started))).unref?.())
    const settled = await Promise.race([waiting, aborted, timeout])
    promise.dispose()
    if (settled === "aborted") return { logs, calls, error: "whoever asked went away" }
    if (settled === "timeout") return { logs, calls, error: `it ran for more than ${limits.wallMs / 60_000} minutes` }
    if (settled.error) {
      const error = context.dump(settled.error)
      settled.error.dispose()
      return { logs, calls, error: stopped ?? messageOf(error) }
    }
    const value = context.dump(settled.value)
    settled.value.dispose()
    return { result: value, logs, calls }
  } catch (cause) {
    return { logs, calls, error: stopped ?? (cause instanceof Error ? cause.message : String(cause)) }
  } finally {
    // Calls still running are left to finish on their own; their answers go nowhere.
    try {
      for (const deferred of deferreds) if (deferred.alive) deferred.dispose()
      context.dispose()
      runtime.dispose()
    } catch {
      // A context with live handles (a call still out): the runtime goes with the process's GC.
    }
  }
}

const messageOf = (error: unknown) => {
  if (error && typeof error === "object") {
    const { name, message, stack } = error as { name?: string; message?: string; stack?: string }
    const where = typeof stack === "string" ? stack.split("\n").find((line) => line.includes("program.js")) : undefined
    return `${name ?? "Error"}: ${message ?? JSON.stringify(error)}${where ? ` (${where.trim()})` : ""}`
  }
  return String(error)
}
