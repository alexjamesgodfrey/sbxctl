/** `sbx version`: which sbxctl this is. It imports only what says so (scripts run it to look). */
import { parseArgs } from "node:util"
import pkg from "../package.json" with { type: "json" }
import { ownCommit } from "./core/pin.ts"

export const runVersion = (rest: string[]): number => {
  const commit = ownCommit()
  // Set when a repo's pin made another sbxctl run this one (core/pin.ts).
  const pinned = process.env.SBXCTL_PINNED
  // An option it does not have is refused (exit 2), as everywhere.
  if (parseArgs({ args: rest, options: { json: { type: "boolean" } }, strict: true }).values.json) console.log(JSON.stringify({ name: pkg.name, version: pkg.version, commit: commit ?? null, pinned: Boolean(pinned) }, null, 2))
  else console.log(`${pkg.name} ${pkg.version}${commit ? ` (${commit.slice(0, 12)})` : ""}${pinned ? ", the one this repo pins" : ""}`)
  return 0
}
