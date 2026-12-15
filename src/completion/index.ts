/**
 * CLI entrypoints for `sbx completion`, internal `sbx _complete`, and background `sbx _refresh-config`.
 *
 * Kept lightweight (zero provider/plugin/Effect imports) so `cli.ts` can dispatch directly here on
 * the fast path without loading `cli-main.ts`.
 */
import { parseArgs } from "node:util"
import { complete, formatCompleteOutput } from "./engine.ts"
import { detectShell, formatInstallResult, removeCompletion, setupCompletion, supportedShellsList } from "./install.ts"
import { completionScript, normalizeShell } from "./shells.ts"

class Usage extends Error {}

const shellsText = supportedShellsList()

/** `sbx completion SHELL [--json] | setup [SHELL] [--dry-run] [--json] | remove [SHELL] [--dry-run] [--json]`. */
export const runCompletion = (rest: string[], prog: string): number => {
  const usage = `usage: ${prog} completion <${shellsText.replaceAll(", ", "|")}> [--json] | setup [SHELL] [--dry-run] [--json] | remove [SHELL] [--dry-run] [--json]`
  const [first, ...more] = rest
  try {
    if (first === "setup" || first === "remove") {
      const { values, positionals } = parseArgs({
        args: more,
        options: { "dry-run": { type: "boolean" }, json: { type: "boolean" } },
        allowPositionals: true,
        strict: true,
      })
      if (positionals.length > 1) throw new Usage(`too many arguments: ${positionals.slice(1).join(" ")}`)
      const given = positionals[0]
      const shell = given ? normalizeShell(given) : detectShell()
      if (!shell) {
        if (given) throw new Usage(`unknown shell ${JSON.stringify(given)}: supported shells are ${shellsText}`)
        throw new Usage(`could not detect your shell from $SHELL: name one (${shellsText}), e.g. \`${prog} completion ${first} zsh\``)
      }
      const dryRun = values["dry-run"] ?? false
      const result = first === "setup" ? setupCompletion(shell, { dryRun }) : removeCompletion(shell, { dryRun })
      if (values.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
      else process.stdout.write(formatInstallResult(result))
      return 0
    }

    const { values, positionals } = parseArgs({ args: rest, options: { json: { type: "boolean" } }, allowPositionals: true, strict: true })
    if (positionals.length !== 1) throw new Usage(`name a shell (${shellsText}), or run \`${prog} completion setup\``)
    const shell = normalizeShell(positionals[0])
    if (!shell) throw new Usage(`unknown shell ${JSON.stringify(positionals[0])}: supported shells are ${shellsText}`)
    const script = completionScript(shell)
    if (values.json) process.stdout.write(`${JSON.stringify({ shell, script }, null, 2)}\n`)
    else process.stdout.write(script)
    return 0
  } catch (cause) {
    if (cause instanceof Usage || (cause as { code?: string }).code?.startsWith("ERR_PARSE_ARGS")) {
      process.stderr.write(`${prog}: ${(cause as Error).message}\n${usage}\n`)
      return 2
    }
    throw cause
  }
}

/**
 * Internal `sbx _complete [--index N] [--no-descriptions] -- <words...>`:
 * invoked by shell completion hooks on Tab. Never prints errors to stdout/stderr.
 */
export const runComplete = (rest: string[]): number => {
  try {
    let index: number | undefined
    let descriptions = true
    let words: string[] = []
    const sep = rest.indexOf("--")
    const flagPart = sep >= 0 ? rest.slice(0, sep) : rest
    if (sep >= 0) words = rest.slice(sep + 1)

    for (let i = 0; i < flagPart.length; i++) {
      const a = flagPart[i]!
      if (a === "--index" && i + 1 < flagPart.length) {
        const parsed = Number.parseInt(flagPart[++i]!, 10)
        if (Number.isFinite(parsed) && parsed >= 0) index = parsed
      } else if (a.startsWith("--index=")) {
        const parsed = Number.parseInt(a.slice("--index=".length), 10)
        if (Number.isFinite(parsed) && parsed >= 0) index = parsed
      } else if (a === "--no-descriptions") {
        descriptions = false
      } else if (sep < 0) {
        words.push(a)
      }
    }

    const effectiveIndex = index ?? Math.max(0, words.length - 1)
    const result = complete(words, effectiveIndex)
    process.stdout.write(formatCompleteOutput(result, { descriptions }))
  } catch {
    // Never corrupt the user's interactive prompt on Tab.
    process.stdout.write(":4\n")
  }
  return 0
}

/**
 * Internal `sbx _refresh-config`: detached background refresh of stale control-plane caches,
 * spawned by `_complete` when a signed-in control plane's `.config.json` is missing or older
 * than `HANDED_SECONDS`. Always exits 0 silently.
 */
export const runRefreshConfig = async (): Promise<number> => {
  try {
    const { refreshControlCaches } = await import("../control/client.ts")
    await refreshControlCaches()
  } catch {
    // Silent best-effort refresh.
  }
  return 0
}
