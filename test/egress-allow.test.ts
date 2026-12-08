/**
 * Sandboxes held to a list of destinations ([egress] allow): what a profile asks for, what the
 * engine hands the provider, and the routes Modal is given. On the in-memory provider.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Effect, Exit } from "effect"
import type { Capability, SandboxPlugin } from "../src/core/plugin.ts"
import { SbxError } from "../src/core/provider.ts"
import { ALL_CAPABILITIES, fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-egress-allow-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { teamFileOnly } = await import("../src/core/team-settings.ts")
const { egressAllow, egressHeader } = await import("../src/plugins/egress/index.ts")
const { outboundRoutes } = await import("../src/providers/modal/index.ts")
const PROFILE_DIR = join(TMP, "profile")
mkdirSync(PROFILE_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const SETTINGS = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: false, prompt: "" },
  repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}
const engineOf = (plugins: ReadonlyArray<SandboxPlugin>, capabilities: ReadonlyArray<Capability> = ALL_CAPABILITIES) => {
  const provider = fakeProvider({ capabilities })
  return Effect.runPromiseExit(
    makeEngine({ name: "jobs", base: "jobs", dir: PROFILE_DIR, provider: provider.definition, plugins, settings: SETTINGS, shared: false, source: "" }, new Store(":memory:")).pipe(Effect.provide(provider.layer)),
  ).then((exit) => ({ exit, provider }))
}
const made = async (plugins: ReadonlyArray<SandboxPlugin>) => {
  const { exit, provider } = await engineOf(plugins)
  if (!Exit.isSuccess(exit)) throw Cause.squash(exit.cause)
  return { engine: exit.value, provider }
}
const refusal = (exit: Exit.Exit<unknown, SbxError>) => {
  if (Exit.isSuccess(exit)) throw new Error("expected a refusal")
  return (Cause.squash(exit.cause) as SbxError).message
}

/** A plugin that needs a destination of its own, and holds nobody to a list. */
const needy: SandboxPlugin = { id: "needy", kind: "tool", sandbox: () => ({ outbound: { allow: ["relay.example.net", "198.51.100.0/24"] } }) }

describe("[egress] allow", () => {
  test("holds the sandbox to the list, with what other plugins need added to it", async () => {
    const { engine } = await made([egressAllow({ allow: ["API.openai.com", "*.github.com"] }), needy, egressHeader({ domain: "api.example.com", headers: { Authorization: "Bearer $T" }, secret: "s" })])
    const plan = await Effect.runPromise(engine.plan("job"))
    expect(plan.spec.outbound).toEqual({ only: true, allow: ["api.openai.com", "*.github.com", "relay.example.net", "198.51.100.0/24"] })
    expect(plan.spec.egress.map((rule) => rule.domain)).toEqual(["api.example.com"])
  })

  test("without it nothing is held, whatever plugins would need of a list", async () => {
    const { engine } = await made([needy])
    expect((await Effect.runPromise(engine.plan("job"))).spec.outbound).toBeUndefined()
  })

  test("an empty list leaves only the hosts the credentials are for", async () => {
    const { engine } = await made([egressAllow({ allow: [] })])
    expect((await Effect.runPromise(engine.plan("job"))).spec.outbound).toEqual({ only: true, allow: [] })
  })

  test("is refused by name on a provider that cannot hold a sandbox to one", async () => {
    const { exit } = await engineOf([egressAllow({ allow: ["example.com"] })], ALL_CAPABILITIES.filter((c) => c !== "egress.allowlist"))
    expect(refusal(exit)).toContain('the egress-allow plugin needs "egress.allowlist"')
  })

  test("takes domains and CIDRs, and says what is neither", () => {
    expect(() => egressAllow({ allow: ["example.com", "*.example.com", "10.0.0.0/8", "2001:db8::/32"] })).not.toThrow()
    for (const bad of ["*", "https://example.com", "example.com/path", "example", "*.com.", "a b.com", "exa_mple.com"]) {
      expect(() => egressAllow({ allow: [bad] }), bad).toThrow("allow takes domains")
    }
  })

  test("in config.toml: a list, or false for none; only the profile's file can change it", () => {
    const BASE = '[profiles.a.modal]\nprofile = "m"\n[profiles.a.ssh]\nenabled = true\n'
    const root = (text: string) => {
      const path = join(TMP, `config-${Math.random().toString(36).slice(2)}.toml`)
      writeFileSync(path, text)
      return tomlRoot(path)
    }
    const ids = (text: string) => root(text).profile("a").plugins.map((p) => p.id)
    expect(ids(BASE)).not.toContain("egress-allow")
    expect(ids(BASE + '[profiles.a.egress]\nallow = ["api.openai.com"]\n')).toContain("egress-allow")
    expect(ids(BASE + "[profiles.a.egress]\nallow = []\n")).toContain("egress-allow")
    expect(() => root(BASE + '[profiles.a.egress]\nallow = "api.openai.com"\n').profile("a")).toThrow("[egress] allow is a list of domains and CIDRs")
    expect(() => root(BASE + '[profiles.a.egress]\nallow = ["not a domain"]\n').profile("a")).toThrow("[egress] allow takes domains")
    expect(teamFileOnly("egress.allow")).toBeDefined()
  })
})

describe("the routes Modal is given", () => {
  const route = {
    tls: (p: { domains: string[] }) => ({ tls: p.domains }) as never,
    ip: (p: { cidrs: string[] }) => ({ ip: p.cidrs }) as never,
    any: () => ({ any: true, block: () => ({ any: true, blocked: true }) }) as never,
  }
  test("not held: anything goes, after the header rules", () => {
    expect(outboundRoutes(route, undefined)).toEqual([{ any: true, block: expect.any(Function) }] as never)
  })
  test("held: the domains as TLS, the CIDRs by address, and the rest blocked", () => {
    expect(outboundRoutes(route, { only: true, allow: ["api.openai.com", "*.github.com", "198.51.100.0/24"] })).toEqual([{ tls: ["api.openai.com", "*.github.com"] }, { ip: ["198.51.100.0/24"] }, { any: true, blocked: true }] as never)
    expect(outboundRoutes(route, { only: true, allow: [] })).toEqual([{ any: true, blocked: true }] as never)
  })
})
