/** Who this machine's person is in the knowledge store: their GitHub name, when it can be known. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { run, STATE_DIR } from "../core/host.ts"
import { currentServedContext } from "../core/served.ts"
import { account, me } from "../core/shared.ts"

let asked: Promise<string> | undefined

/**
 * `given` when the profile says it ([knowledge] person); else the GitHub name `gh` is signed in
 * with, asked once and kept in sbx's state directory; else this machine's account name. With
 * SBX_USER set (acting as someone else) it is that name, as everywhere.
 */
export const person = (given?: string): Promise<string> => {
  if (given) return Promise.resolve(given)
  if (currentServedContext()?.user || process.env.SBX_USER) return Promise.resolve(account())
  return (asked ??= (async () => {
    const kept = join(STATE_DIR, "knowledge-person")
    if (existsSync(kept)) {
      const name = readFileSync(kept, "utf8").trim()
      if (name) return name
    }
    const got = await run("gh", ["api", "user", "--jq", ".login"], { timeoutMs: 15_000 }).catch(() => null)
    const login = got && got.code === 0 ? got.stdout.trim() : ""
    if (!/^[A-Za-z0-9-]{1,39}$/.test(login)) return account(me())
    mkdirSync(STATE_DIR, { recursive: true })
    writeFileSync(kept, `${login}\n`)
    return login
  })())
}
