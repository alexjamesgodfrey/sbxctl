/**
 * `sbx serve` for a configuration in code, for trying a control plane on this machine's Docker by
 * hand (TESTING.md, "A control plane, and two people signed in to it"). Local Docker is a provider
 * of code only, and who signs in to a control plane is kept in its database, which only one with a
 * config.toml has: so this one is told that Ada (an admin) and Bo are there. Never for anything
 * real: that is `sbx serve`, with a database.
 *
 *   ISSUER=http://127.0.0.1:8399 PORT=8321 SBX_CONFIG_DIR=... SBX_STATE_DIR=... bun test/control-plane.ts
 */
import { oidc } from "../src/auth/oidc.ts"
import { loadUser } from "../src/core/config.ts"
import { serve } from "../src/control/server.ts"
import { peopleOf } from "./people.ts"

const root = await loadUser()
if (!root) throw new Error("SBX_CONFIG_DIR has no configuration")
const auth = oidc({ issuer: process.env.ISSUER ?? "http://127.0.0.1:8399", clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {} }) })
serve({
  root: { ...root, profile: (name) => ({ ...root.profile(name), auth }) },
  host: "127.0.0.1",
  port: Number(process.env.PORT ?? 8321),
  say: (line) => console.error(line),
})
