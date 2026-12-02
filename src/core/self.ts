/** Run this same CLI as a subprocess (used when a command needs another profile's provider). */
import { run } from "./host.ts"

export const self = (args: ReadonlyArray<string>, options: { input?: string } = {}) => {
  // Compiled into a single binary there is no script path; from source, bun runs argv[1].
  const script = process.argv[1]
  const viaScript = script !== undefined && /\.(ts|js|mjs)$/.test(script)
  return run(process.execPath, [...(viaScript ? [script] : []), ...args], options)
}
