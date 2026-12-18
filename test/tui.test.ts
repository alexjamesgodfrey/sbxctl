/**
 * The TUI (src/tui), driven the way a person drives it: keys pressed on a made-up setup
 * (src/tui/fixtures.ts), then what the screen says and which `sbx` commands it would have run.
 * Every dependency is a fake (src/tui/preview.ts): no terminal, no clock, no CLI, no sandbox.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createTestRenderer } from "@opentui/core/testing"
import { choicesOf, newSandbox, profileActions, sandboxActions } from "../src/tui/actions.ts"
import { createTui, type TuiDeps } from "../src/tui/app.ts"
import { bareDetails, BROKEN, liveDetails, NOW, profiles, sandboxes } from "../src/tui/fixtures.ts"
import { matches } from "../src/tui/fuzzy.ts"
import { fixtureWorld, ON, renderScenario, SCENARIOS, type Scenario, type World } from "../src/tui/preview.ts"
import { shortRepo } from "../src/tui/state.ts"

type Keys = Scenario["keys"]

const scenario = (name: string) => SCENARIOS.find((s) => s.name === name)!
const keys = (...steps: Keys): Scenario => ({ name: "keys", about: "", keys: steps })
/** A named scenario, or keys pressed from the home screen; `more` are pressed after either. */
const render = (from: string | Scenario, more: Keys = [], width = 120, height = 34) => {
  const base = typeof from === "string" ? scenario(from) : from
  return renderScenario({ ...base, keys: [...base.keys, ...more] }, width, height)
}
const WAIT = { wait: "work" } as const
const byName = (name: string) => sandboxes().find((sandbox) => sandbox.name === name)!
const ids = (name: string) => sandboxActions(byName(name)).map((action) => action.id)
/** The fake setup with one part of it broken. */
const failing = (deps: Partial<TuiDeps>, ...steps: Keys) => renderScenario(keys(...steps), 120, 34, fixtureWorld(), deps)

describe("the sandbox list", () => {
  test("every scenario draws without logging anything", async () => {
    for (const s of SCENARIOS) {
      const { text, logs } = await render(s)
      expect(text.length, s.name).toBeGreaterThan(0)
      expect(logs, s.name).toBe("")
    }
  })

  test("groups the sandboxes by profile, the default one first and marked", async () => {
    const { text } = await render("sandboxes")
    const rows = text.split("\n")
    const at = (part: string) => rows.findIndex((row) => row.includes(part))
    expect(at("work · default  Modal acme/dev")).toBeGreaterThan(0)
    expect(at("personal  Modal jdoe/main")).toBeGreaterThan(at("work · default"))
    expect(at("○ web")).toBeLessThan(at("personal  Modal"))
    expect(at("○ blog")).toBeGreaterThan(at("personal  Modal"))
    expect(text).toContain("5 sandboxes · 1 awake · 1 crashed")
  })

  test("gives each row its status mark, status, how long ago, and short repo", async () => {
    const { text } = await render("sandboxes")
    expect(text).toMatch(/› ● api +awake +2h ago +acme\/api/)
    expect(text).toMatch(/✗ render +crashed +3d ago +acme\/render-farm/)
    expect(text).toMatch(/○ web +asleep +3h ago +acme\/web/)
    expect(text).toMatch(/○ blog +asleep +4d ago +jdoe\/blog/)
    expect(text).toMatch(/◇ notes +new +6m ago +—/)
  })

  test("shows the selected sandbox's record beside it", async () => {
    const { text } = await render("sandboxes")
    expect(text).toContain("● awake · woke 2h ago")
    expect(text).toMatch(/Profile +work · Modal acme\/dev/)
    expect(text).toMatch(/Workdir +\/work\/api/)
    expect(text).toMatch(/Instance +sb-01FIXTURE0SANDBOX000000001/)
    expect(text).toMatch(/Snapshot +im-01FIXTURE0SNAPSHOT00000001 · 1 older/)
    expect(text).toMatch(/Created +9d ago/)
    expect(text).toMatch(/Slept +20h ago/)
    expect(text).toMatch(/tailscale +registered, node id napi11CNTRL/)
    expect(text).toMatch(/t3 +paired/)
  })

  test("moving the cursor changes the details", async () => {
    const { text, app } = await render(keys(...ON.web))
    expect(app.state.selected.sandbox).toBe("web")
    expect(text).toContain("○ asleep · slept 3h ago")
    expect(text).toMatch(/Branch +redesign/)
    expect(text).toMatch(/Instance +— none running/)
    expect(text).not.toContain("sb-01FIXTURE0SANDBOX000000001")
    const end = await render(keys("G"))
    expect(end.app.state.selected.sandbox).toBe("notes")
    expect(end.text).toContain("◇ new · never booted")
    expect(end.text).toMatch(/Repo +— none/)
    expect((await render(keys("G", "g", "k"))).app.state.selected.sandbox).toBe("api")
  })

  test("a sandbox whose profile is gone, or does not resolve, says so", async () => {
    const world = fixtureWorld()
    world.sandboxes.push({ ...byName("web"), name: "old", profile: "retired" }, { ...byName("web"), name: "probe", profile: "lab" })
    const { text } = await renderScenario(keys(), 120, 34, world)
    expect(text).toContain("retired  not in the configuration")
    expect(text).toContain("lab  ✗ does not resolve")
  })

  test("with no sandboxes it says how to make one", async () => {
    const { text } = await renderScenario(keys(), 120, 34, { ...fixtureWorld(), sandboxes: [] })
    expect(text).toContain("No sandboxes yet. Press n to create one.")
    expect(text).toContain("0 sandboxes · none awake")
  })
})

describe("the filter", () => {
  test("is fuzzy on name, profile and repo", () => {
    expect(matches("blg", ["blog"])).toBe(true)
    expect(matches("acme web", ["web", "work", "acme/web"])).toBe(true)
    expect(matches("acme blog", ["blog", "personal", "jdoe/blog"])).toBe(false)
    expect(matches("", ["anything"])).toBe(true)
    expect(shortRepo("git@github.com:jdoe/blog.git")).toBe("jdoe/blog")
    expect(shortRepo("https://github.com/acme/web/")).toBe("acme/web")
  })

  test("narrows the list as it is typed, and moves the cursor to what is left", async () => {
    const { text, app } = await render("filter")
    expect(text).toContain("/ blg█")
    expect(text).toContain("› ○ blog")
    expect(text).not.toContain("○ web")
    expect(text).not.toContain("work · default")
    expect(app.state.selected.sandbox).toBe("blog")
  })

  test("matches a profile or a repo too", async () => {
    const personal = await render(keys("/", { type: "personal" }))
    expect(personal.text).toContain("○ blog")
    expect(personal.text).toContain("◇ notes")
    expect(personal.text).not.toContain("● api")
    const repo = await render(keys("/", { type: "farm" }))
    expect(repo.app.state.selected.sandbox).toBe("render")
  })

  test("enter keeps it and the keys act on the sandbox found", async () => {
    const { text, app } = await render("filter", ["return"])
    expect(app.state.filter.typing).toBe(false)
    expect(text).toContain("esc clears the filter")
    const opened = await render("filter", ["return", "return"])
    expect(opened.app.state.screen).toEqual({ name: "sandbox", sandbox: "blog" })
  })

  test("esc clears it, typing or not, and the cursor stays where it was", async () => {
    for (const more of [["escape"], ["return", "escape"]] as Keys[]) {
      const { text, app } = await render("filter", more)
      expect(app.state.filter.buffer).toBe("")
      expect(text).toContain("○ web")
      expect(app.state.selected.sandbox).toBe("blog")
    }
  })

  test("says so when nothing matches", async () => {
    const { text, app } = await render(keys("/", { type: "zzz" }))
    expect(text).toContain("Nothing matches the filter.")
    expect(app.state.selected.sandbox).toBeNull()
  })

  test("takes pasted text", async () => {
    const { app } = await render(keys("/", { type: "b" }))
    app.paste("log")
    expect(app.state.filter.buffer).toBe("blog")
    expect(app.state.selected.sandbox).toBe("blog")
  })
})

describe("tags", () => {
  /** The fake setup, with tags on web (asleep, the third of the list). */
  const tagged = (): World => {
    const world = fixtureWorld()
    return { ...world, sandboxes: world.sandboxes.map((s) => (s.name === "web" ? { ...s, plugins: { ...s.plugins, core: { tags: { team: "search", ticket: "ENG-812" } } } } : s)) }
  }
  const on = (...steps: Keys) => renderScenario(keys(...steps), 120, 40, tagged())

  test("are shown with the sandbox, and the filter finds it by them", async () => {
    expect((await on(...ON.web)).text).toMatch(/Tags +team=search ticket=ENG-812/)
    expect((await on(...ON.web)).text).not.toContain("core")
    expect((await on()).text).toMatch(/Tags +— none/)
    const found = await on("/", { type: "eng-812" })
    expect(found.app.state.selected.sandbox).toBe("web")
    expect(found.text).not.toContain("● api")
  })

  test("m sets the ones typed and takes away the ones with a dash, as `sbx tag` does", async () => {
    const asked = await on(...ON.web, "m")
    // Over two lines of the prompt.
    expect(asked.text).toContain("It has: team=search")
    expect(asked.text).toContain("ticket=ENG-812. Wakes nothing")
    expect(asked.text).toContain("tags to set as KEY=VALUE and to take away as -KEY, separated by spaces")
    const confirm = await on(...ON.web, "m", { type: "team=infra env=dev -ticket" }, "return")
    expect(confirm.text).toContain("$ sbx tag web team=infra env=dev --rm ticket")
    expect((await on(...ON.web, "m", { type: "team=infra env=dev -ticket" }, "return", "y", WAIT)).ran).toEqual([["tag", "web", "team=infra", "env=dev", "--rm", "ticket"]])
    // One that has none, awake or not.
    expect((await on("m")).text).toContain("It has none.")
    expect((await on("m", { type: "-old" }, "return", "y", WAIT)).ran).toEqual([["tag", "api", "--rm", "old"]])
  })

  test("what is not a tag is turned down where it is typed, in the CLI's words", async () => {
    const bare = await on("m", { type: "team" }, "return")
    expect(bare.text).toContain('A tag is KEY=VALUE: "team" has no "=" (to take a tag away: -team).')
    expect(bare.app.state.modal?.answers).toEqual([])
    expect((await on("m", "return")).text).toContain("That is not tags to set as KEY=VALUE")
  })

  test("a new sandbox is asked for its tags, which go into its one command", async () => {
    const made = await render(keys("n", { type: "billing" }, "return", "return", "return", "return", { type: "team=search ticket=ENG-9" }, "return", "y", WAIT))
    expect(made.ran).toEqual([["up", "billing", "-p", "work", "--repo", "acme/api", "--tag", "team=search", "--tag", "ticket=ENG-9"]])
    const refused = await render(keys("n", { type: "billing" }, "return", "return", "return", "return", { type: "-team" }, "return"))
    expect(refused.text).toContain("A new sandbox has no tags to take away.")
  })
})

describe("actions on a sandbox", () => {
  test("offer only what its status allows", () => {
    expect(ids("api")).toEqual(["sleep", "pair", "setup", "logs", "activity", "plan", "tags", "remove"])
    expect(ids("web")).toEqual(["wake", "plan", "tags", "remove"])
    expect(ids("notes")).toEqual(["wake", "plan", "tags", "remove"])
    expect(ids("render")).toEqual(["wake", "plan", "tags", "remove"])
  })

  test("are listed with their keys for the sandbox under the cursor", async () => {
    const awake = await render("sandboxes")
    expect(awake.text).toMatch(/s +Sleep/)
    expect(awake.text).toMatch(/l +Logs/)
    expect(awake.text).not.toMatch(/w +Wake/)
    const asleep = await render("asleep")
    expect(asleep.text).toMatch(/w +Wake/)
    expect(asleep.text).not.toMatch(/s +Sleep/)
    expect(asleep.text).not.toMatch(/p +Pair/)
    expect((await render(keys(...ON.notes))).text).toMatch(/w +Boot/)
    expect((await render(keys(...ON.render))).text).toMatch(/w +Create again/)
  })

  test("a key for an action the status rules out does nothing", async () => {
    for (const key of ["s", "p", "t", "l"]) {
      const { app, ran } = await render(keys(...ON.web, key, "y", WAIT))
      expect(app.state.modal, key).toBeNull()
      expect(ran, key).toEqual([])
    }
    const awake = await render(keys("w", "y", WAIT))
    expect(awake.app.state.modal).toBeNull()
    expect(awake.ran).toEqual([])
  })

  test("a chord with an action's letter is not the action", async () => {
    const { app } = await render(keys(...ON.web, "ctrl+w"))
    expect(app.state.modal).toBeNull()
    // As a terminal reports alt+w and cmd+w: without the kitty keyboard protocol, and with it.
    for (const chord of [{ meta: true, sequence: "\x1bw" }, { meta: true, option: true, sequence: "w" }, { super: true, sequence: "w" }]) {
      await app.press({ name: "w", ...chord })
      expect(app.state.modal).toBeNull()
    }
    await app.press({ name: "w", sequence: "w" })
    expect(app.state.modal?.action.id).toBe("wake")
    // Nor is a chord with y the answer to "run it?".
    await app.press({ name: "y", meta: true, sequence: "y" })
    await app.press({ name: "y", ctrl: true, sequence: "\x19" })
    expect(app.state.modal?.action.id).toBe("wake")
    expect(app.state.run).toBeNull()
  })

  test("each builds exactly its command for the selected sandbox", async () => {
    const cases: [Keys, string[]][] = [
      [[...ON.web, "w", "y"], ["up", "web"]],
      [[...ON.notes, "w", "y"], ["up", "notes"]],
      [[...ON.render, "w", "y"], ["up", "render"]],
      [["s", "y"], ["sleep", "api"]],
      [["p", "y"], ["pair", "api"]],
      [["t", "y"], ["setup", "api"]],
      [["l"], ["logs", "api"]],
      [["a"], ["plan", "api"]],
      [[...ON.blog, "a"], ["plan", "blog"]],
      [[...ON.blog, "x", { type: "blog" }, "return"], ["rm", "blog"]],
    ]
    for (const [pressed, command] of cases) {
      const { ran, app } = await render(keys(...pressed, WAIT))
      expect(ran, command.join(" ")).toEqual([command])
      expect(app.state.run?.command).toEqual(command)
    }
  })

  test("what changes something shows its command and waits; what only reads runs at once", async () => {
    const { text, app, ran } = await render("confirm-wake")
    expect(text).toContain("Wake · web")
    expect(text).toContain("$ sbx up web")
    expect(text).toContain("It is billed while awake")
    expect(text).toContain("› Yes")
    expect(app.state.run).toBeNull()
    expect(ran).toEqual([])
    expect((await render(keys("l", WAIT))).app.state.modal).toBeNull()
  })

  test("cancelling a confirmation runs nothing", async () => {
    for (const more of [["escape"], ["n"], ["right", "return"], ["tab", "return"]] as Keys[]) {
      const { app, ran } = await render("confirm-wake", [...more, WAIT])
      expect(app.state.modal, more.join(" ")).toBeNull()
      expect(ran, more.join(" ")).toEqual([])
      expect(app.state.screen).toEqual({ name: "sandboxes" })
    }
    expect((await render("confirm-wake", ["return", WAIT])).ran).toEqual([["up", "web"]])
  })

  test("an open sandbox lists its actions under the cursor, with what the chosen one does", async () => {
    const { text, app } = await render("sandbox")
    expect(app.state.screen).toEqual({ name: "sandbox", sandbox: "api" })
    expect(text).toContain("╭─ api ")
    expect(text).toMatch(/› s +Sleep/)
    expect(text).toContain("Copies api's thread transcripts to this machine")
    const logs = await render("sandbox", ["down", "down", "down"])
    expect(logs.text).toMatch(/› l +Logs/)
    expect(logs.text).toContain("Changes nothing.")
    expect((await render("sandbox", ["down", "down", "down", "return", WAIT])).ran).toEqual([["logs", "api"]])
    expect((await render("sandbox", ["return", "y", WAIT])).ran).toEqual([["sleep", "api"]])
    const last = await render("sandbox", ["G"])
    expect(last.text).toMatch(/› x +Remove…/)
  })

  test("its keys work there too, and esc returns to the list with the cursor on it", async () => {
    expect((await render(keys(...ON.web, "return", "w", "y", WAIT))).ran).toEqual([["up", "web"]])
    const back = await render(keys(...ON.web, "return", "escape"))
    expect(back.app.state.screen).toEqual({ name: "sandboxes" })
    expect(back.app.state.selected.sandbox).toBe("web")
  })
})

describe("removing a sandbox", () => {
  test("asks Yes or No, with Yes chosen: enter removes it", async () => {
    const { text, app, ran } = await render("confirm-remove")
    expect(text).toContain("Remove · blog")
    expect(text).toContain("Deletes blog: its running instance, its snapshots")
    expect(text).toContain("$ sbx rm blog")
    expect(text).toContain("› Yes")
    expect(app.state.run).toBeNull()
    expect(ran).toEqual([])
    expect((await render("confirm-remove", ["return", WAIT])).ran).toEqual([["rm", "blog"]])
  })

  test("No, or esc, removes nothing", async () => {
    const no = await render("confirm-remove", ["right", "return", WAIT])
    expect(no.ran).toEqual([])
    const cancelled = await render("confirm-remove", ["escape", "y", WAIT])
    expect(cancelled.app.state.modal).toBeNull()
    expect(cancelled.ran).toEqual([])
    expect(cancelled.text).toContain("› ○ blog")
  })

  test("refused by sbx, its output offers the forced removal", async () => {
    const { text, app } = await render("run-refused")
    expect(text).toContain("✗ failed (exit 1)")
    expect(text).toContain('sbx: blog still has 1 unarchived thread(s) in T3 ("Fix login").')
    expect(text).toContain("sbx refused. Press f to insist: “Remove without checking T3”. It asks first.")
    expect(text).toContain("f force")
    expect(app.state.sandboxes!.some((sandbox) => sandbox.name === "blog")).toBe(true)
  })

  test("the forced removal asks again, and only the name runs it", async () => {
    const asked = await render("confirm-force")
    expect(asked.text).toContain("Remove without checking T3 · blog")
    expect(asked.text).toContain("$ sbx rm --force blog")
    expect(asked.ran).toEqual([["rm", "blog"]])
    const cancelled = await render("confirm-force", ["escape", WAIT])
    expect(cancelled.ran).toEqual([["rm", "blog"]])
    const forced = await render("confirm-force", [{ type: "blog" }, "return", WAIT])
    expect(forced.ran).toEqual([["rm", "blog"], ["rm", "--force", "blog"]])
    expect(forced.text).toContain("✓ finished")
    expect(forced.text).toContain("sbx: removed blog")
    expect(forced.app.state.sandboxes!.some((sandbox) => sandbox.name === "blog")).toBe(false)
    const home = await render("confirm-force", [{ type: "blog" }, "return", WAIT, "escape"])
    expect(home.text).not.toContain("○ blog")
    expect(home.app.state.selected.sandbox).toBe("notes")
  })

  test("f is offered only after a refusal", async () => {
    const ok = await render("run-ok", ["f"])
    expect(ok.app.state.modal).toBeNull()
    const home = await render(keys(...ON.blog, "f"))
    expect(home.app.state.modal).toBeNull()
  })
})

describe("a new sandbox", () => {
  test("asks for a name and refuses one the CLI would", async () => {
    const { text } = await render("new-name")
    expect(text).toContain("Name: billing█")
    expect(text).toContain("1 of 6")
    for (const bad of ["Billing", "-billing", "bill_ing", "a".repeat(32)]) {
      const refused = await render(keys("n", { type: bad }, "return"))
      expect(refused.text, bad).toContain("That is not a new name: lowercase letters, digits and dashes, 31 at most.")
      expect(refused.app.state.modal?.answers, bad).toEqual([])
    }
    const empty = await render(keys("n", "return"))
    expect(empty.app.state.modal?.answers).toEqual([])
    expect((await render(keys("n", { type: "a".repeat(31) }, "return"))).app.state.modal?.answers).toEqual(["a".repeat(31)])
  })

  test("refuses a name that exists", async () => {
    const { text, app } = await render(keys("n", { type: "web" }, "return"))
    expect(text).toContain("web already exists: choose another name.")
    expect(app.state.modal?.answers).toEqual([])
  })

  test("offers the profiles that resolve, the default one chosen", async () => {
    const { text, app } = await render("new-profile")
    expect(text).toContain("› (•) work  Modal acme/dev · default")
    expect(text).toContain("( ) personal  Modal jdoe/main")
    expect(text).not.toContain("( ) lab")
    expect(app.state.modal?.pick).toBe(1)
  })

  test("starts the repo from the chosen profile's own", async () => {
    expect((await render("new-repo")).text).toContain("Repos: acme/api█")
    const other = await render("new-profile", ["up", "return"])
    expect(other.text).toContain("Repos: █")
    // The third is the provider, which a profile with one is not asked about.
    expect(other.app.state.modal?.answers).toEqual(["billing", "personal", ""])
  })

  test("builds the command from the answers", async () => {
    const { text, ran } = await render("new-confirm")
    expect(text).toContain("$ sbx up billing -p work --repo acme/api --branch payments")
    expect(ran).toEqual([])
    expect((await render("new-confirm", ["y", WAIT])).ran).toEqual([["up", "billing", "-p", "work", "--repo", "acme/api", "--branch", "payments"]])
    const bare = await render(keys("n", { type: "billing" }, "return", "up", "return", "return", "return", "return", "y", WAIT))
    expect(bare.ran).toEqual([["up", "billing", "-p", "personal"]])
    const typed = await render(keys("n", { type: "billing" }, "return", "up", "return", { type: "jdoe/billing" }, "return", "return", "return", "y", WAIT))
    expect(typed.ran).toEqual([["up", "billing", "-p", "personal", "--repo", "jdoe/billing"]])
  })

  test("a repo emptied by hand is left out", async () => {
    const emptied = Array.from("acme/api", () => "backspace")
    const { ran } = await render("new-repo", [...emptied, "return", "return", "return", "y", WAIT])
    expect(ran).toEqual([["up", "billing", "-p", "work"]])
    const edited = await render("new-repo", ["ctrl+u", { type: "acme/billing" }, "return", "return", "return", "y", WAIT])
    expect(edited.ran).toEqual([["up", "billing", "-p", "work", "--repo", "acme/billing"]])
  })

  test("esc goes back a question, keeping its answer, and out from the first", async () => {
    const tags = await render("new-confirm", ["escape"])
    expect(tags.text).toContain("Tags: █")
    const back = await render("new-confirm", ["escape", "escape"])
    expect(back.text).toContain("Branch: payments█")
    const repo = await render("new-confirm", ["escape", "escape", "escape"])
    expect(repo.text).toContain("Repos: acme/api█")
    const profile = await render("new-confirm", ["escape", "escape", "escape", "escape"])
    expect(profile.text).toContain("› (•) work")
    const name = await render("new-confirm", ["escape", "escape", "escape", "escape", "escape"])
    expect(name.text).toContain("Name: billing█")
    const out = await render("new-confirm", ["escape", "escape", "escape", "escape", "escape", "escape", WAIT])
    expect(out.app.state.modal).toBeNull()
    expect(out.ran).toEqual([])
  })

  test("the cursor lands on it once it exists", async () => {
    const { app, text } = await render("new-confirm", ["y", WAIT, "escape"])
    expect(app.state.selected.sandbox).toBe("billing")
    expect(text).toMatch(/› ● billing +awake/)
  })

  test("is not offered when no profile resolves", () => {
    expect(newSandbox({ defaultProfile: "lab", profiles: [{ name: "lab", error: BROKEN }] }, [])).toBeUndefined()
    const action = newSandbox(profiles(), ["api"])!
    expect(action.asks!.map((ask) => ask.label)).toEqual(["Name", "Profile", "Provider", "Repos", "Branch", "Tags"])
  })

  test("a branch is asked only when there is a repo: typed, or the profile's own", () => {
    const action = newSandbox(profiles(), [])!
    const branch = action.asks!.find((ask) => ask.label === "Branch")!
    expect(branch.given!(["x", "personal", "", ""])).toBe("")
    expect(branch.given!(["x", "personal", "", "acme/web"])).toBeUndefined()
    expect(branch.given!(["x", "work", "", ""])).toBeUndefined()
  })

  test("what it says it does is what the profile chosen has", () => {
    const action = newSandbox(profiles(), [])!
    expect(action.effect).toContain("in work")
    expect(action.effect).toContain("clones acme/api")
    const none = { defaultProfile: "bare", profiles: [{ name: "bare", provider: "exe.dev", providers: [{ name: "exe", description: "exe.dev" }], plugins: ["ssh", "sleep"], defaultRepo: null }] }
    const bare = newSandbox(none, [])!.effectFor!(["x", "bare", "", ""])
    expect(bare).toContain("clones no repo")
    expect(bare).toContain("Its profile's plugins: ssh, sleep")
    expect(bare).not.toContain("T3")
    expect(action.effectFor!(["x", "personal", "", "acme/web acme/api"])).toContain("clones acme/web, acme/api, starts T3")
  })

  test("several repos, separated by spaces, are one --repo each: the main one first", () => {
    const action = newSandbox(profiles(), ["api"])!
    expect(action.command(["multi", "work", "", "acme/web  acme/api acme/shared", "", ""])).toEqual(["up", "multi", "-p", "work", "--repo", "acme/web", "--repo", "acme/api", "--repo", "acme/shared"])
  })
})

describe("a new sandbox in a profile with several providers", () => {
  const NITRO = { name: "nitro", description: "AWS Nitro sbx/sbx (us-west-2)" }
  /** The fixture, with `work` able to make a sandbox on AWS as well. */
  const world = (): World => {
    const base = fixtureWorld()
    const profiles = base.profiles.profiles.map((p) => (p.name === "work" && !("error" in p) ? { ...p, providers: [...p.providers, NITRO] } : p))
    return { ...base, profiles: { ...base.profiles, profiles }, sandboxes: base.sandboxes.map((s) => (s.name === "web" ? { ...s, plugins: { core: { provider: "nitro" } } } : s)) }
  }
  const named = (...steps: Keys) => renderScenario(keys("n", { type: "billing" }, "return", ...steps), 120, 34, world())

  test("asks which, offering the ones its configuration names, its own chosen", async () => {
    const { text, app } = await named("return")
    expect(text).toContain("Provider")
    expect(text).toContain("where it runs, and stays")
    expect(text).toContain("› (•) modal  Modal acme/dev · default")
    expect(text).toContain("( ) nitro  AWS Nitro sbx/sbx (us-west-2)")
    expect(text).toContain("3 of 7")
    expect(app.state.modal?.answers).toEqual(["billing", "work"])
  })

  test("the one chosen goes into the command", async () => {
    const chosen = await named("return", "down", "return", "return", "return", "return")
    expect(chosen.text).toContain("$ sbx up billing -p work --provider nitro --repo acme/api")
    expect((await named("return", "down", "return", "return", "return", "return", "y", WAIT)).ran).toEqual([["up", "billing", "-p", "work", "--provider", "nitro", "--repo", "acme/api"]])
    expect((await named("return", "return", "return", "return", "return", "y", WAIT)).ran).toEqual([["up", "billing", "-p", "work", "--provider", "modal", "--repo", "acme/api"]])
  })

  test("a profile with one is not asked, on the way forward or back", async () => {
    const repo = await named("up", "return")
    expect(repo.text).toContain("Repos: █")
    // personal has no repo, so no branch is asked: name, profile, repos, tags and the confirmation.
    expect(repo.text).toContain("3 of 5")
    expect((await named("up", "return", "escape")).text).toContain("› (•) personal")
    expect((await named("up", "return", "return", "return", "y", WAIT)).ran).toEqual([["up", "billing", "-p", "personal"]])
  })

  test("esc from the repo comes back to it, keeping the choice", async () => {
    const back = await named("return", "down", "return", "escape")
    expect(back.text).toContain("› (•) nitro")
    expect(back.app.state.modal?.answers).toEqual(["billing", "work"])
    expect((await named("return", "down", "return", "escape", "escape")).text).toContain("› (•) work")
  })

  test("the profile says where else, and a sandbox where it is", async () => {
    const home = await renderScenario(keys(), 120, 34, world())
    expect(home.text).toContain("work · default  Modal acme/dev (or nitro)")
    // The cursor on web, which was made on the second provider.
    const web = await renderScenario(keys(...ON.web), 120, 34, world())
    expect(web.text).toContain("work · AWS Nitro sbx/sbx (us-west-2)")
    const api = await renderScenario(keys(), 120, 34, world())
    expect(api.text).toMatch(/Profile +work · Modal acme\/dev +│/)
  })
})

describe("the run screen", () => {
  test("shows the command and its output as it arrives", async () => {
    const { text, app } = await render("running")
    expect(text).toMatch(/[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] running +Wake · web/)
    expect(text).toContain("$ sbx up web")
    expect(text).toContain("sbx: waking web")
    expect(text).toContain("sbx:   booting")
    expect(text).not.toContain("ready in")
    expect(app.state.run?.status).toBe("running")
  })

  test("shows how it ended and how long it took, and reads the list again", async () => {
    const { text, app } = await render("run-ok")
    expect(text).toMatch(/✓ finished +Wake · web +0s/)
    expect(text).toContain("sbx: web ready in 21s")
    expect(text).toContain("web: https://work-web.example.ts.net")
    expect(text).toContain("5 sandboxes · 2 awake")
    expect(app.state.sandboxes!.find((sandbox) => sandbox.name === "web")!.status).toBe("awake")
    const home = await render("run-ok", ["escape"])
    expect(home.text).toMatch(/› ● web +awake +just now/)
    expect(home.text).toContain("✓ last action ok")
    expect(home.text).toMatch(/s +Sleep/)
  })

  test("a failure shows its exit status", async () => {
    const { text } = await render("doctor")
    expect(text).toMatch(/✗ failed \(exit 1\) +Doctor · work/)
    expect(text).toContain("FIX  github: secret sbx-github is missing")
    expect((await render("doctor", ["escape"])).text).toContain("✗ last action failed")
  })

  test("a command that cannot start says why", async () => {
    const { text } = await failing({ run: () => Promise.reject(new Error("spawn sbx ENOENT")) }, "l", WAIT)
    expect(text).toContain("✗ failed (exit 127)")
    expect(text).toContain("could not start: spawn sbx ENOENT")
  })

  test("leaving it keeps the action running, and o returns to it", async () => {
    const left = await render("running", ["escape"])
    expect(left.app.state.screen).toEqual({ name: "sandboxes" })
    expect(left.app.state.run?.status).toBe("running")
    expect(left.text).toMatch(/[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] running/)
    const returned = await render("running", ["escape", "o"])
    expect(returned.app.state.screen.name).toBe("run")
    expect(returned.text).toContain("sbx: waking web")
  })

  test("a second action is refused while one runs", async () => {
    for (const second of [["s"], ["x"], ["n"], ["l"], ["return", "return"]] as Keys[]) {
      const { text, app, ran } = await render("running", ["escape", "g", ...second])
      expect(ran, second.join(" ")).toEqual([["up", "web"]])
      expect(app.state.modal, second.join(" ")).toBeNull()
      expect(text, second.join(" ")).toContain("An action is still running: press o to watch it.")
    }
  })

  test("a long line is folded between words, and one without spaces is cut", async () => {
    const { text } = await render("run-refused", [], 112, 20)
    expect(text).toMatch(/Archive them in T3 first, or `sbx rm --force +│/)
    expect(text).toContain("│   blog`.")
    const url = "https://example.test/" + "a".repeat(140)
    const cut = await failing({ run: async (_, onLine) => (onLine(`see ${url}`), onLine(""), onLine("done"), 0) }, "l", WAIT)
    const rows = cut.text.split("\n")
    const at = rows.findIndex((row) => row.includes("see https://example.test/"))
    expect(rows[at]!.replace(/[│ ]/g, "").length).toBe(115)
    expect(rows[at + 1]).toMatch(/│ {3}a+ +│/)
    expect(rows[at + 2]).toMatch(/│ +│/)
    expect(rows[at + 3]).toContain("done")
  })

  test("output longer than the screen scrolls back, and stops at its ends", async () => {
    const end = await render(keys("l", WAIT))
    expect(end.text).toContain("magicsock: derp-1 connected")
    expect(end.text).not.toContain("step 1 of 48")
    const up = await render("logs")
    expect(up.text).toContain("10 lines back · G follows the end")
    expect(up.text).not.toContain("magicsock: derp-1 connected")
    const top = await render(keys("l", WAIT, "g", "k", "k"))
    expect(top.text).toContain("step 1 of 48")
    expect(top.app.state.run!.back).toBe(52 - 27)
    const followed = await render(keys("l", WAIT, "g", "G"))
    expect(followed.app.state.run!.back).toBe(0)
    expect(followed.text).toContain("magicsock: derp-1 connected")
    expect((await render(keys("l", WAIT, "pageup", "pagedown", "j"))).app.state.run!.back).toBe(0)
  })
})

describe("live details", () => {
  test("are never read unasked", async () => {
    const { text, inspected } = await render(keys("down", "down", "up", "up", "return", "escape", "tab", "tab", "r"))
    expect(inspected).toEqual([])
    expect(text).toContain("press i to read what runs in it")
  })

  test("appear in the details once asked for", async () => {
    const { text, inspected } = await render("live")
    expect(inspected).toEqual(["api"])
    expect(text).toContain("read just now · i reads again")
    expect(text).toMatch(/Boot +ready/)
    expect(text).toMatch(/Setup +✓ succeeded +1h ago/)
    expect(text).toMatch(/Threads +2 open · 1 archived/)
    expect(text).toMatch(/○ idle +Hello from Claude +1h ago/)
    expect(text).toMatch(/● running +Fix the flaky upload test +1m ago/)
    expect(text).not.toContain("Bump the dependencies")
    expect(text).toMatch(/Docker +1 running/)
    expect(text).toMatch(/api-postgres-1 +postgres:16 +Up 2 hours/)
  })

  test("show in the open sandbox too, and stay in sight on a short terminal", async () => {
    const { text } = await render(keys("return", "i", WAIT), [], 84, 24)
    expect(text).toMatch(/Boot +ready/)
    expect(text).toMatch(/● running +Fix the flaky upload test/)
    expect(text).toMatch(/› s +Sleep/)
  })

  test("tolerate parts that are not there", async () => {
    const { text } = await render({ ...keys("i", WAIT), live: bareDetails() })
    expect(text).toMatch(/Boot +booting/)
    expect(text).toMatch(/Setup +— no setup script has run/)
    expect(text).toMatch(/Threads +— T3 did not answer/)
    expect(text).toMatch(/Docker +— not in this sandbox/)
    const idle = await render({ ...keys("i", WAIT), live: { boot: "failed: no repo", setup: { exitCode: 3, at: "2026-12-02T17:00:00Z" }, threads: [], containers: [] } })
    expect(idle.text).toMatch(/Boot +failed: no repo/)
    expect(idle.text).toMatch(/Setup +✗ failed \(exit 3\) +1h ago/)
    expect(idle.text).toMatch(/Threads +none open/)
    expect(idle.text).toMatch(/Docker +nothing running/)
  })

  test("a read that fails says why", async () => {
    const { text } = await render({ ...keys("i", WAIT), live: new Error("api is asleep; `sbx up api` first\nmore") })
    expect(text).toContain("✗ could not read")
    expect(text).toContain("api is asleep; `sbx up api` first")
    expect(text).not.toContain("more")
  })

  test("a sandbox that is not awake has none", async () => {
    const { text, inspected } = await render(keys(...ON.web, "i", WAIT))
    expect(inspected).toEqual([])
    expect(text).toContain("web is not awake: nothing runs in it to read.")
    expect(text).not.toContain("Live")
  })

  test("are dropped when the sandbox goes to sleep", async () => {
    const { app, text } = await render(keys("i", WAIT, "s", "y", WAIT, "escape"))
    expect(app.state.live).toEqual({})
    expect(text).toMatch(/› ○ api +asleep/)
  })
})

describe("profiles", () => {
  test("list each with its provider, sandboxes and plugins", async () => {
    const { text, app } = await render("profiles")
    expect(app.state.selected.profile).toBe("work")
    expect(text).toMatch(/personal +Modal jdoe\/main +2 +tailscale, tailscale-ssh, github/)
    expect(text).toMatch(/› work · default +Modal acme\/dev +3 · 1 awake +tailscale, models, github/)
    expect(text).toMatch(/Repo +acme\/api +for new sandboxes/)
    expect(text).toMatch(/Plugins +tailscale, models, github, aws, docker, codex, claude, lazyvim, t3, rex/)
    expect(text).toMatch(/Sandboxes +● api +✗ render +○ web/)
    expect(text).toMatch(/d +Doctor/)
  })

  test("one that does not resolve shows its error, and can only be renamed or removed", async () => {
    const { text, app, ran } = await render("profile-broken", ["d", "z", WAIT])
    expect(text).toMatch(/› lab +✗ profile lab: needs a sandbox provider, e\.g\. provider: modal/)
    expect(text).toContain("✗ does not resolve")
    expect(text).toContain("Fix the configuration, then press r to read it again.")
    expect(text).not.toMatch(/d +Doctor/)
    expect(app.state.modal).toBeNull()
    expect(ran).toEqual([])
    expect(profileActions({ name: "lab", error: BROKEN }).map((a) => a.command(["lab2"]))).toEqual([["profile", "rename", "lab", "lab2"], ["profile", "rm", "lab"]])
    // A repo's profile is the repo's to change.
    expect(profileActions({ name: "app", provider: "Modal acme/dev", providers: [{ name: "modal", description: "Modal acme/dev" }], plugins: [], defaultRepo: null, fromRepo: "/src/app" }).map((a) => a.id)).toEqual(["doctor", "settings"])
  })

  test("doctor runs for the selected profile", async () => {
    expect((await render("doctor")).ran).toEqual([["doctor", "-p", "work"]])
    expect((await render(keys("tab", "up", "d", WAIT))).ran).toEqual([["doctor", "-p", "personal"]])
  })

  test("a profile opens like a sandbox, with its actions under the cursor", async () => {
    const { text, app } = await render(keys("tab", "return"))
    expect(app.state.screen).toEqual({ name: "profile", profile: "work" })
    expect(text).toContain("╭─ profile work ")
    expect(text).toMatch(/› d +Doctor/)
    expect(text).toContain("Checks that work is ready")
    expect((await render(keys("tab", "return", "return", WAIT))).ran).toEqual([["doctor", "-p", "work"]])
    expect((await render(keys("tab", "return", "down", "return", WAIT))).ran).toEqual([["profile", "settings", "work"]])
    const back = await render(keys("tab", "return", "escape", "escape"))
    expect(back.app.state.screen).toEqual({ name: "sandboxes" })
  })

  test("a configuration that cannot be read says so, and the sandboxes still show", async () => {
    const unread = { loadProfiles: () => Promise.reject(new Error("no configuration: create ~/.config/sbx/config.toml\n(see the README)")) }
    const { text, app } = await failing(unread)
    expect(text).toContain("Could not read the configuration: no configuration: create ~/.config/sbx/config.toml")
    expect(text).not.toContain("see the README")
    expect(text).toMatch(/› ● api +awake/)
    expect(text).not.toContain("not in the configuration")
    expect((await failing(unread, "n")).app.state.modal).toBeNull()
    expect(app.state.profiles).toBeNull()
    expect((await failing(unread, "tab")).text).toContain("Could not read the configuration")
  })

  test("a state that cannot be read says so, and r reads again", async () => {
    let reads = 0
    const flaky = { loadSandboxes: () => (reads++ === 0 ? Promise.reject(new Error("database is locked")) : Promise.resolve(sandboxes())) }
    const first = await failing(flaky)
    expect(first.text).toContain("Could not read the sandboxes: database is locked")
    expect(first.text).toContain("Press r to read again.")
    reads = 0
    const again = await failing(flaky, "r")
    expect(again.text).toMatch(/› ● api +awake/)
    expect(again.text).not.toContain("Could not read")
    // The quiet re-read clears it just as well.
    reads = 0
    expect((await failing(flaky, { change: () => {} })).text).not.toContain("Could not read")
  })
})

describe("reading the local state again", () => {
  test("a refresh asks for the sandboxes that went to sleep by themselves, then shows them", async () => {
    const setup = await createTestRenderer({ width: 120, height: 30 })
    let world = sandboxes()
    let checked = 0
    const app = createTui(
      setup.renderer,
      {
        loadSandboxes: async () => world,
        loadProfiles: async () => profiles(),
        check: async () => {
          checked++
          world = world.map((sandbox) => (sandbox.name === "api" ? { ...sandbox, status: "asleep" as const } : sandbox))
        },
        run: async () => 0,
        inspect: async () => liveDetails(),
        now: () => NOW,
      },
      { animate: false },
    )
    try {
      await app.refresh()
      await app.settled()
      expect(checked).toBe(1)
      expect(app.state.sandboxes!.find((sandbox) => sandbox.name === "api")!.status).toBe("asleep")
      // The quiet re-read every few seconds doesn't ask.
      await app.reread()
      expect(checked).toBe(1)
    } finally {
      app.dispose()
      await setup.dispose()
    }
  })

  test("leaves the cursor on its sandbox when rows come and go", async () => {
    const { app, text } = await render(
      keys(...ON.web, {
        change: (world) => {
          world.sandboxes.unshift({ ...byName("web"), name: "aaa" })
          world.sandboxes = world.sandboxes.filter((sandbox) => sandbox.name !== "render")
        },
      }),
    )
    expect(app.state.selected.sandbox).toBe("web")
    expect(text).toMatch(/› ○ web/)
    expect(text).toMatch(/○ aaa/)
    expect(text).not.toContain("render")
  })

  test("moves the cursor to the row in its place when its sandbox is gone", async () => {
    const gone = (name: string) => ({
      change: (world: World) => {
        world.sandboxes = world.sandboxes.filter((sandbox) => sandbox.name !== name)
      },
    })
    expect((await render(keys(...ON.render, gone("render")))).app.state.selected.sandbox).toBe("web")
    expect((await render(keys(...ON.notes, gone("notes")))).app.state.selected.sandbox).toBe("blog")
  })

  test("a read that fails leaves the list as it was", async () => {
    let reads = 0
    const { text } = await failing(
      { loadSandboxes: () => (reads++ === 0 ? Promise.resolve(sandboxes()) : Promise.reject(new Error("database is locked"))) },
      { change: () => {} },
    )
    expect(text).toMatch(/› ● api +awake/)
    expect(text).not.toContain("database is locked")
  })

  test("shows a status that changed elsewhere, with the actions that now apply", async () => {
    const { text } = await render(
      keys({
        change: (world) => {
          world.sandboxes[0] = { ...world.sandboxes[0]!, status: "asleep", instanceId: null, sleptAt: world.now / 1000 }
        },
      }),
    )
    expect(text).toMatch(/› ○ api +asleep +just now/)
    expect(text).toMatch(/w +Wake/)
    expect(text).toContain("5 sandboxes · none awake")
  })

  test("an open sandbox that was removed elsewhere gives way to the list", async () => {
    const removed = { change: (world: World) => void world.sandboxes.splice(1, 1) }
    expect((await render(keys(...ON.blog, "return", removed))).app.state.screen).toEqual({ name: "sandboxes" })
    expect((await render(keys(...ON.blog, "return", "?", removed, "escape"))).app.state.screen).toEqual({ name: "sandboxes" })
  })
})

describe("the frame", () => {
  test("before the first read it says what it is doing", async () => {
    const { text } = await render("loading")
    expect(text).toMatch(/[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏] {2}Reading the sandboxes/)
    expect(text).toMatch(/─+━+─+/)
    expect(text).toContain("nothing is woken")
  })

  test("the footer names the keys that apply", async () => {
    const wide = await render("asleep", [], 160, 34)
    for (const hint of ["↑↓ move", "enter open", "/ filter", "tab profiles", "w wake", "a plan", "x remove", "n new", "r refresh", "? help", "q quit"]) {
      expect(wide.text, hint).toContain(hint)
    }
    expect(wide.text).not.toContain("s sleep")
    expect(wide.text).not.toContain("i live")
    const awake = await render("sandboxes", [], 180, 34)
    for (const hint of ["i live", "s sleep", "p pair", "t setup", "l logs", "a plan", "x remove"]) expect(awake.text, hint).toContain(hint)
    expect((await render("run-ok", ["escape"], 180, 34)).text).toContain("o output")
  })

  test("help lists every key an action has", async () => {
    const { text } = await render("help", [], 120, 40)
    const actions = [...sandboxes().flatMap((sandbox) => sandboxActions(sandbox)), ...profiles().profiles.flatMap(profileActions), newSandbox(profiles(), [])!]
    const forced = actions.flatMap((action) => (action.forced ? [action.forced] : []))
    // The column of keys, without the words beside it.
    const listed = text.split("\n").slice(3, 21).map((row) => row.slice(2, 16)).join("\n")
    const shown = listed.split(/\s+/)
    for (const action of [...actions, ...forced]) expect(shown, action.id).toContain(action.key)
    for (const key of ["enter", "esc", "tab", "/", "?", "q", "i", "o", "r"]) expect(shown, key).toContain(key)
  })

  test("help scrolls where the terminal is too short for it", async () => {
    const short = await render("help", [], 60, 16)
    expect(short.text).toContain("↓ more")
    expect(short.text).not.toContain("help · quit")
    const end = await render("help", ["G"], 60, 16)
    expect(end.text).toContain("↑ more")
    expect(end.text).toContain("help · quit")
    expect(end.text).toContain("again every few seconds.")
    expect((await render("help", ["G", "g"], 60, 16)).app.state.screen).toMatchObject({ name: "help", top: 0 })
  })

  test("q quits from every screen", async () => {
    const screens: Keys[] = [[], ["return"], ["tab"], ["tab", "return"], ["?"], ["l", WAIT], ["l", WAIT, "?"], ["/", { type: "web" }, "return"]]
    for (const screen of screens) {
      const { quits } = await render(keys(...screen, "q"))
      expect(quits, screen.join(" ")).toBe(1)
    }
  })

  test("ctrl+c quits where q is a letter to type, or nothing", async () => {
    for (const screen of [["/"], ["n"], [...ON.blog, "x"], [...ON.web, "w"]] as Keys[]) {
      expect((await render(keys(...screen, "q"))).quits, screen.join(" ")).toBe(0)
      expect((await render(keys(...screen, "q", "ctrl+c"))).quits, screen.join(" ")).toBe(1)
    }
  })

  test("quitting while an action runs takes ctrl+c twice", async () => {
    const asked = await render("running", ["q"])
    expect(asked.quits).toBe(0)
    expect(asked.text).toContain("An action is running: wait for it, or ctrl+c twice to quit and stop it.")
    const armed = await render("running", ["ctrl+c"])
    expect(armed.quits).toBe(0)
    expect(armed.text).toContain("An action is running: ctrl+c again to quit anyway, and stop it.")
    expect((await render("running", ["ctrl+c", "ctrl+c"])).quits).toBe(1)
    expect((await render("running", ["ctrl+c", "down", "ctrl+c"])).quits).toBe(0)
  })

  test("follows the terminal's theme", async () => {
    const setup = await createTestRenderer({ width: 80, height: 24 })
    const app = createTui(
      setup.renderer,
      { loadSandboxes: async () => sandboxes(), loadProfiles: async () => profiles(), run: async () => 0, inspect: async () => liveDetails(), now: () => NOW },
      { animate: false },
    )
    try {
      expect(app.state.theme).toBe("dark")
      setup.renderer.emit("theme_mode", "light")
      expect(app.state.theme).toBe("light")
    } finally {
      app.dispose()
      await setup.dispose()
    }
  })
})

describe("small terminals", () => {
  /** The border is whole: nothing was drawn over it or past it. */
  const framed = (text: string, width: number, height: number) => {
    const rows = text.split("\n").slice(0, height)
    expect(rows[0]!.startsWith("╭")).toBe(true)
    expect(rows[height - 1]!.startsWith("╰")).toBe(true)
    for (const row of rows.slice(1, -1)) expect(`${row[0]}${row[width - 1]}`).toBe("││")
  }

  test("a narrow one puts the details under the list", async () => {
    const { text, logs } = await render("sandboxes", [], 84, 24)
    expect(logs).toBe("")
    framed(text, 84, 24)
    const rows = text.split("\n")
    const at = (part: string) => rows.findIndex((row) => row.includes(part))
    expect(text).toMatch(/› ● api +awake +2h ago +acme\/api/)
    expect(at("● awake · woke 2h ago")).toBeGreaterThan(at("◇ notes"))
    expect(text).toContain("? help · q quit")
  })

  test("a short one keeps the cursor's row, and the open sandbox keeps its actions", async () => {
    const home = await render(keys(...ON.notes), [], 60, 12)
    framed(home.text, 60, 12)
    expect(home.text).toMatch(/› ◇ notes +new/)
    expect(home.text).toContain("q quit")
    const open = await render(keys(...ON.web, "return"), [], 60, 12)
    framed(open.text, 60, 12)
    expect(open.text).toContain("○ asleep · slept 3h ago")
    expect(open.text).toMatch(/› w +Wake/)
  })

  test("prompts still show what is asked and what would run", async () => {
    const remove = await render("confirm-remove", [], 60, 16)
    expect(remove.text).toContain("$ sbx rm blog")
    expect(remove.text).toContain("› Yes")
    const create = await render("new-profile", [], 50, 12)
    expect(create.text).toContain("› (•) work")
    const confirm = await render("new-confirm", [], 50, 12)
    expect(confirm.text).toContain("$ sbx up billing -p work")
    expect(confirm.text).toContain("--branch payments")
    expect(confirm.text).toContain("› Yes")
  })

  test("the run screen keeps its status and the end of the output", async () => {
    const { text } = await render("run-refused", [], 60, 14)
    framed(text, 60, 14)
    expect(text).toContain("✗ failed (exit 1)")
    expect(text).toContain("sbx refused. Press f to insist")
    const logs = await render(keys("l", WAIT), [], 60, 10)
    expect(logs.text).toContain("magicsock: derp-1 connected")
  })

  test("no size makes any screen throw", async () => {
    for (const [width, height] of [[200, 60], [100, 30], [70, 20], [44, 12], [30, 8], [16, 5], [6, 3]] as const) {
      for (const s of SCENARIOS) {
        const { text, logs } = await renderScenario(s, width, height)
        expect(text.length, `${s.name} at ${width}x${height}`).toBeGreaterThan(0)
        expect(logs, `${s.name} at ${width}x${height}`).toBe("")
      }
    }
  })
})

describe("a profile's settings", () => {
  const work = { name: "work", provider: "Modal acme/dev", providers: [{ name: "modal", description: "Modal acme/dev" }], plugins: [], defaultRepo: null }

  test("are listed by sbx, read only", () => {
    const settings = profileActions(work).find((a) => a.id === "settings")!
    expect(settings).toMatchObject({ key: "c", confirm: { kind: "none" } })
    expect(settings.command([])).toEqual(["profile", "settings", "work"])
  })

  test("one of yours is turned with a choice and a yes, and written by sbx", () => {
    const team = { ...work, name: "team", fromRepo: "/src/team", switches: [{ key: "rex.app", value: true }, { key: "t3.auto_pair", value: false }] }
    const change = profileActions(team).find((a) => a.id === "change")!
    expect(change).toMatchObject({ key: "e", confirm: { kind: "yes" } })
    expect(choicesOf(change.asks![0], [])!.options.map((o) => o.label)).toEqual(["rex.app  on → off", "t3.auto_pair  off → on"])
    expect(change.command(["rex.app"])).toEqual(["profile", "set", "team", "rex.app", "false"])
    expect(change.command(["t3.auto_pair"])).toEqual(["profile", "set", "team", "t3.auto_pair", "true"])
    expect(change.effect).toContain("What shapes its sandboxes is the repo's.")
    // Nothing to turn, no action.
    expect(profileActions({ ...team, switches: [] }).map((a) => a.id)).not.toContain("change")
  })
})

describe("a new profile", () => {
  /** What the machine has to pick from is read from HOME: one Modal sign-in, nothing else. */
  const withHome = async <T>(run: () => Promise<T>): Promise<T> => {
    const saved = { HOME: process.env.HOME, AWS_CONFIG_FILE: process.env.AWS_CONFIG_FILE, AWS_SHARED_CREDENTIALS_FILE: process.env.AWS_SHARED_CREDENTIALS_FILE }
    const home = mkdtempSync(join(tmpdir(), "sbx-tui-home-"))
    writeFileSync(join(home, ".modal.toml"), '[me]\ntoken_id = "a"\ntoken_secret = "b"\n')
    Object.assign(process.env, { HOME: home, AWS_CONFIG_FILE: join(home, "none"), AWS_SHARED_CREDENTIALS_FILE: join(home, "none") })
    try {
      return await run()
    } finally {
      for (const [k, v] of Object.entries(saved)) v === undefined ? delete process.env[k] : (process.env[k] = v)
    }
  }

  test("N on the profiles asks where, then the rest, and runs sbx profile add", () =>
    withHome(async () => {
      const first = await render(keys("tab", "N"))
      expect(first.text).toContain("› (•) Modal")
      expect(first.text).toContain("1 of 5")
      const { ran } = await render("profile-new-confirm", ["y", WAIT])
      expect(ran).toEqual([["profile", "add", "dev", "--provider", "modal", "--modal-profile", "me", "--environment", "main", "--repo", "acme/dev", "--plugins", "codex,claude,lazyvim,t3,sleep"]])
    }))

  test("its plugins are boxes to check: the agents in a terminal and sleep to start with", () =>
    withHome(async () => {
      const box = await render("profile-new-plugins")
      expect(box.text).toContain("› [x] codex")
      expect(box.text).toContain("[ ] t3")
      expect(box.text).toContain("[ ] rex")
      expect(box.text).toContain("[x] sleep")
      expect(box.text).toContain("space checks")
      // Space takes one away as well; esc from the confirmation comes back to the boxes as they were.
      const none = await render("profile-new-plugins", ["space", "down", "space", "return"])
      expect(none.app.state.modal?.answers.at(-1)).toBe("lazyvim,sleep")
      const back = await render("profile-new-plugins", ["space", "return", "escape"])
      expect(back.text).toContain("› [ ] codex")
      expect(back.text).toContain("[x] claude")
    }))

  test("with no profile yet, the sandbox list says N and offers it", () =>
    withHome(async () => {
      const empty = (): World => ({ ...fixtureWorld(), profiles: { defaultProfile: "", profiles: [] }, sandboxes: [] })
      const { text, app } = await renderScenario(keys("N"), 120, 34, empty())
      expect(text).toContain("No profiles yet. Press N to add one")
      expect(app.state.modal?.action.id).toBe("new profile")
    }))
})
