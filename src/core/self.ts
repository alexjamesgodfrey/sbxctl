/** Run this same CLI as a subprocess (when a command needs another profile, or from the TUI). */
import { run } from "./host.ts"

/** How this CLI is started: from source bun runs argv[1]; compiled into a binary, the binary is all. */
export const selfCommand = (script: string = process.argv[1] ?? ""): string[] => [process.execPath, ...(/\.(ts|js|mjs)$/.test(script) ? [script] : [])]

export const self = (args: ReadonlyArray<string>, options: { input?: string } = {}) => {
  const [executable, ...prefix] = selfCommand()
  return run(executable!, [...prefix, ...args], options)
}
