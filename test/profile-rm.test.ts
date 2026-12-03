/** Removing a profile from config.toml as text (core/toml.ts `withoutProfile`). */
import { describe, expect, test } from "bun:test"
import { parse } from "smol-toml"
import { withoutProfile } from "../src/core/toml.ts"

const CONFIG = `# sbx config
default_profile = "old"

[defaults.tailscale]
enabled = true
tailnet = "example.ts.net"

# ---- old (to go)
[profiles.old.modal]
profile = "acme"

[profiles.old.tailscale]
tag = "tag:old"         # its tag

[[profiles.old.egress.header]]
domain = "a.example"
headers = { X = "1" }

# ---- keep
[profiles.keep.modal]
profile = "other"

[profiles."older".modal]
profile = "x"
`

describe("removing a profile from config.toml", () => {
  test("its tables, the comments right above them and a default naming it go; the rest stays as written", () => {
    const out = withoutProfile(CONFIG, "old")
    expect(out).not.toContain("profiles.old")
    expect(out).not.toContain("# ---- old")
    expect(out).not.toContain("default_profile")
    expect(out).toContain("# sbx config")
    expect(out).toContain("# ---- keep\n[profiles.keep.modal]\nprofile = \"other\"")
    expect(out).toContain('[profiles."older".modal]')
    expect(Object.keys((parse(out) as { profiles: object }).profiles)).toEqual(["keep", "older"])
  })

  test("a profile whose name starts another's leaves that one alone; a quoted name is found", () => {
    expect(withoutProfile(CONFIG, "older")).toContain("[profiles.old.modal]")
    expect(withoutProfile(CONFIG, "older")).not.toContain("older")
  })

  test("a default naming another profile stays", () => {
    expect(withoutProfile(CONFIG, "keep")).toContain('default_profile = "old"')
  })
})
