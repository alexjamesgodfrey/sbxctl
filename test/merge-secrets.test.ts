/**
 * `sbx team merge`'s secrets (core/merge-secrets.ts): what one name kept with a profile's providers
 * or its one store becomes another's. Every place here is a stand-in; nothing is reached.
 */
import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import type { Root } from "../src/core/config.ts"
import { keysFor, mergeProfileSecrets, mergeSecrets, type SecretPlace } from "../src/core/merge-secrets.ts"
import type { SandboxProviderShape } from "../src/core/provider.ts"
import { personSecret } from "../src/plugins/github/index.ts"

type Kept = Map<string, Record<string, string>>

/** A place that keeps secrets in `kept`: it lists them unless `unlisted`, takes them away unless `keeps`. */
const place = (name: string, kept: Kept, options: { readonly unlisted?: boolean; readonly keeps?: boolean } = {}) => {
  const opened = { count: 0 }
  const one: SecretPlace = {
    ...(options.unlisted ? {} : { list: async () => [...kept.keys()] }),
    has: async (secret) => kept.has(secret),
    read: async (secret) => {
      const values = kept.get(secret)
      if (!values) throw new Error(`no ${secret}`)
      return values
    },
    put: async (secret, values) => void kept.set(secret, { ...values }),
    ...(options.keeps ? {} : { remove: async (secret: string) => kept.delete(secret) }),
  }
  return { opened, place: { name, within: <A>(use: (p: SecretPlace) => Promise<A>) => (opened.count++, use(one)) } }
}

const github = (person: string, token: string): Record<string, string> => ({ [`SBX_GH_TOKEN_${person.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`]: token, [`SBX_GH_LOGIN_${person.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`]: "octo", EXPIRES_AT: "2027-01-01T00:00:00Z" })

describe("merging a person's secrets", () => {
  test("a GitHub secret's keys name the new person", () => {
    expect(keysFor(github("ada-l", "t1"), "ada-l", "ada")).toEqual({ SBX_GH_TOKEN_ADA: "t1", SBX_GH_LOGIN_ADA: "octo", EXPIRES_AT: "2027-01-01T00:00:00Z" })
  })

  test("moves the old name's own and its plugin secrets, keeps the new name's own, leaves everyone else's", async () => {
    const modal: Kept = new Map([
      ["p.ada-l.linear", { KEY: "l1" }],
      ["p.ada-l.taken", { KEY: "old" }],
      ["p.ada.taken", { KEY: "new" }],
      [personSecret("ada-l"), github("ada-l", "t1")],
      ["p.ada-lx.other", { KEY: "x" }],
      ["sbx-github-ada-lx", github("ada-lx", "t9")],
      ["team-openai", { KEY: "team" }],
    ])
    const exe: Kept = new Map([
      ["p.ada-l.linear", { KEY: "l1" }],
      [personSecret("ada-l"), github("ada-l", "t1")],
      ["p.ada-l.hidden", { KEY: "h" }],
    ])
    const listing = place("modal", modal)
    const vault = place("exe", exe, { unlisted: true })
    const done = await mergeSecrets({ from: "ada-l", to: "ada", places: [listing.place, vault.place], personSecrets: [personSecret], dryRun: false })

    expect(done.moved).toEqual(["p.ada-l.linear -> p.ada.linear (modal)", "sbx-github-ada-l -> sbx-github-ada (modal)", "p.ada-l.linear -> p.ada.linear (exe)", "sbx-github-ada-l -> sbx-github-ada (exe)"])
    expect(done.keptTheirs).toEqual(["p.ada-l.taken (modal)"])
    expect(done.failed).toEqual([])
    expect(done.left).toEqual([])
    // A place that can't list is asked about what is known, and says what it was not asked.
    expect(done.unchecked).toEqual(["exe: can't list what it keeps, so only p.ada-l.linear, p.ada-l.taken, sbx-github-ada-l was looked for there; any other p.ada-l.* it keeps is left"])
    expect(vault.opened.count).toBe(2)

    expect([...modal.keys()].sort()).toEqual(["p.ada-lx.other", "p.ada.linear", "p.ada.taken", "sbx-github-ada", "sbx-github-ada-lx", "team-openai"])
    expect(modal.get("p.ada.taken")).toEqual({ KEY: "new" })
    expect(modal.get("p.ada.linear")).toEqual({ KEY: "l1" })
    expect(modal.get("sbx-github-ada")).toEqual({ SBX_GH_TOKEN_ADA: "t1", SBX_GH_LOGIN_ADA: "octo", EXPIRES_AT: "2027-01-01T00:00:00Z" })
    expect(modal.get("sbx-github-ada-lx")).toEqual(github("ada-lx", "t9"))
    expect([...exe.keys()].sort()).toEqual(["p.ada-l.hidden", "p.ada.linear", "sbx-github-ada"])

    // Again: nothing left to move.
    const again = await mergeSecrets({ from: "ada-l", to: "ada", places: [listing.place, vault.place], personSecrets: [personSecret], dryRun: false })
    expect(again.secrets).toEqual([])
  })

  test("a dry run says what would happen and changes nothing", async () => {
    const modal: Kept = new Map([
      ["p.ada-l.linear", { KEY: "l1" }],
      ["p.ada-l.taken", { KEY: "old" }],
      ["p.ada.taken", { KEY: "new" }],
    ])
    const before = JSON.stringify([...modal])
    const done = await mergeSecrets({ from: "ada-l", to: "ada", places: [place("modal", modal).place], personSecrets: [personSecret], dryRun: true })
    expect(done.secrets).toEqual([
      { name: "p.ada-l.linear", to: "p.ada.linear", place: "modal", action: "would move", removed: true },
      { name: "p.ada-l.taken", to: "p.ada.taken", place: "modal", action: "would keep theirs", removed: true },
    ])
    expect(JSON.stringify([...modal])).toBe(before)
  })

  test("a place that can't take a secret away keeps the old copy, and says so", async () => {
    const kept: Kept = new Map([["p.ada-l.linear", { KEY: "l1" }]])
    const once = await mergeSecrets({ from: "ada-l", to: "ada", places: [place("vault", kept, { keeps: true }).place], personSecrets: [], dryRun: false })
    expect(once.moved).toEqual(["p.ada-l.linear -> p.ada.linear (vault)"])
    expect(once.left).toEqual(["p.ada-l.linear (vault)"])
    const again = await mergeSecrets({ from: "ada-l", to: "ada", places: [place("vault", kept, { keeps: true }).place], personSecrets: [], dryRun: false })
    expect(again.moved).toEqual([])
    expect(again.secrets.map((one) => one.action)).toEqual(["left"])
  })

  test("one that fails is said, and the old copy stays", async () => {
    const kept: Kept = new Map([["p.ada-l.linear", { KEY: "l1" }]])
    const broken = place("modal", kept)
    const failing = { name: "modal", within: <A>(use: (p: SecretPlace) => Promise<A>) => broken.place.within((one) => use({ ...one, put: async () => Promise.reject(new Error("refused")) })) }
    const done = await mergeSecrets({ from: "ada-l", to: "ada", places: [failing], personSecrets: [], dryRun: false })
    expect(done.failed).toEqual([{ name: "p.ada-l.linear", place: "modal", error: "refused" }])
    expect([...kept.keys()]).toEqual(["p.ada-l.linear"])
  })
})

describe("a profile's secrets", () => {
  /** A provider definition and its secret calls over `kept`. */
  const provider = (name: string, kept: Kept, unlisted = false) => ({
    def: { name, description: `${name} (test)` },
    shape: {
      ...(unlisted ? {} : { listSecrets: Effect.sync(() => [...kept.keys()]) }),
      hasSecret: (secret: string) => Effect.sync(() => kept.has(secret)),
      readSecret: (secret: string) => Effect.sync(() => kept.get(secret)!),
      putSecret: (secret: string, values: Readonly<Record<string, string>>) => Effect.sync(() => void kept.set(secret, { ...values })),
      deleteSecret: (secret: string) => Effect.sync(() => kept.delete(secret)),
    } as unknown as SandboxProviderShape,
  })
  const rootOf = (profile: Record<string, unknown>, toml: Record<string, unknown> = {}) =>
    ({ path: "/x.toml", defaultProfile: "app", names: ["app"], toml, profile: () => profile }) as unknown as Root

  test("each provider, a profile's own p.{person} names asked of one that can't list", async () => {
    const modal: Kept = new Map([[personSecret("ada-l"), github("ada-l", "t1")]])
    const exe: Kept = new Map([["p.ada-l.linear", { KEY: "l1" }]])
    const a = provider("modal", modal)
    const b = provider("exe", exe, true)
    const root = rootOf({ provider: a.def, providers: [a.def, b.def] }, { profiles: { app: { mcp: { servers: [{ secret: "p.{person}.linear" }] } } } })
    const shapes: Record<string, SandboxProviderShape> = { modal: a.shape, exe: b.shape }
    const done = await mergeProfileSecrets(
      {
        root,
        profileName: "app",
        runProvider: (_p, use, on) => Effect.runPromise(use(shapes[on!]!)) as never,
        runEngine: () => Promise.resolve([personSecret]) as never,
      },
      "ada-l",
      "ada",
      false,
    )
    expect(done.profile).toBe("app")
    expect(done.places).toEqual(["modal (test)", "exe (test)"])
    expect(done.moved).toEqual(["sbx-github-ada-l -> sbx-github-ada (modal (test))", "p.ada-l.linear -> p.ada.linear (exe (test))"])
    expect([...modal.keys()]).toEqual(["sbx-github-ada"])
    expect([...exe.keys()]).toEqual(["p.ada.linear"])
  })

  test("with the one store, only the store", async () => {
    const kept: Kept = new Map([["p.ada-l.linear", { KEY: "l1" }], [personSecret("ada-l"), github("ada-l", "t1")]])
    const store = {
      kind: "sandbox-secrets",
      name: "aws",
      description: "store (test)",
      has: async (name: string) => kept.has(name),
      read: async (name: string) => kept.get(name) ?? null,
      put: async (name: string, values: Readonly<Record<string, string>>) => void kept.set(name, { ...values }),
      remove: async (name: string) => kept.delete(name),
      list: async () => [...kept.keys()],
    }
    const done = await mergeProfileSecrets(
      { root: rootOf({ provider: { name: "modal", description: "modal" }, secretStore: store }), profileName: "app", runProvider: () => Promise.reject(new Error("not asked")), runEngine: () => Promise.reject(new Error("no engine")) },
      "ada-l",
      "ada",
      false,
    )
    expect(done.places).toEqual(["store (test)"])
    expect([...kept.keys()].sort()).toEqual(["p.ada.linear", "sbx-github-ada"])
    expect(kept.get("sbx-github-ada")).toEqual({ SBX_GH_TOKEN_ADA: "t1", SBX_GH_LOGIN_ADA: "octo", EXPIRES_AT: "2027-01-01T00:00:00Z" })
  })
})
