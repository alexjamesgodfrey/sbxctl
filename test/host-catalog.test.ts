/**
 * `sbx` typed on a control plane's own machine (src/control/host-catalog.ts): its config file is
 * only the bootstrap, and what it reads is in its database. The real `sbx`, on a SQLite file.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { readsHere } from "../src/control/host-catalog.ts"
import { teamKey } from "../src/core/team-settings.ts"
import { fileState } from "../src/state/file.ts"
import { keepPeople, keepProfile, keepSettings, peopleOf } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-host-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const CLI = resolve(import.meta.dir, "..", "src", "cli.ts")

const machine = async (name: string, more = "") => {
  const dir = join(TMP, name)
  const [db, file] = [join(dir, "kept.db"), join(dir, "config.toml")]
  mkdirSync(join(dir, "state"), { recursive: true })
  mkdirSync(join(dir, "home"), { recursive: true })
  writeFileSync(file, `default_profile = "dev"\n[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "https://id.example.com"\nclient_id = "sbx"\n${more}`)
  await keepPeople(db, peopleOf({ ada: { admin: true } }))
  await keepSettings(db, { provider: "modal", modal: { profile: "acme", environment: "nowhere" }, ssh: { enabled: true }, sandbox: { cpu: 3 }, aws: { enabled: true, role_arn: "arn:aws:iam::123456789012:role/sbx" } })
  await keepProfile(db, "app", { sandbox: { cpu: 2 } })
  await keepProfile(db, "dev", { sandbox: { memory: 4096 }, access: { people: ["ada"] } })
  const env = { PATH: process.env.PATH ?? "", HOME: join(dir, "home"), SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBX_REPO: "off" }
  const run = (args: string[], over: Record<string, string> = {}) => {
    const done = Bun.spawnSync([process.execPath, CLI, ...args], { cwd: dir, env: { ...env, ...over }, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 30_000 })
    const out = done.stdout.toString()
    return { exit: done.exitCode, out, err: done.stderr.toString(), json: () => JSON.parse(out) as Record<string, any> }
  }
  return { dir, db, file, state: fileState({ path: db }), run }
}

describe("on a control plane's own machine", () => {
  test("what reads finds the profiles in its database, and the file's default_profile picks one", async () => {
    const m = await machine("reads")
    const listed = m.run(["profile", "ls", "--json"])
    expect(listed.exit, listed.err).toBe(0)
    expect(listed.json().defaultProfile).toBe("dev")
    expect((listed.json().profiles as Array<{ name: string }>).map((one) => one.name).sort()).toEqual(["app", "dev"])
    // Nothing is said of a profile that is not there, by any of them.
    for (const args of [["doctor", "--provider", "modal", "--json"], ["plan", "x", "--json"], ["ls", "--json"], ["profile", "show", "app"], ["inspect", "x", "--json"], ["logs", "x"], ["init"]]) {
      const got = m.run(args)
      expect(got.err + got.out, args.join(" ")).not.toMatch(/unknown profile|unknown command|configured: none|no configuration/)
    }
    expect(Array.isArray(m.run(["doctor", "--provider", "modal", "--json"]).json().findings)).toBe(true)
    // Its settings, the team's and the profile's own; none of them this machine's to change.
    const settings = m.run(["profile", "settings", "dev", "--json"])
    expect(settings.exit, settings.err).toBe(0)
    const entries = (settings.json().sections as Array<{ entries: Array<{ setting: string; value: unknown; from: string; changeable: boolean }> }>).flatMap((one) => one.entries)
    const of = (setting: string) => entries.find((one) => one.setting === setting)
    expect(of("sandbox.cpu")).toMatchObject({ value: 3, from: "team defaults" })
    expect(of("sandbox.memory")).toMatchObject({ value: 4096, from: "profile (control plane)" })
    expect(entries.filter((one) => one.changeable)).toEqual([])
  }, 120_000)

  test("a profile's settings that are the team's are in too", async () => {
    const m = await machine("team-layer")
    await m.state.put(teamKey("dev"), JSON.stringify({ sandbox: { cpu: 6 } }))
    expect(m.run(["profile", "show", "dev"]).json().settings.cpu).toBe(6)
  }, 60_000)

  test("what changes people, profiles or settings is refused as before, and writes nothing", async () => {
    const m = await machine("changes")
    const [before, file] = [await m.state.list(""), await Bun.file(m.file).text()]
    for (const args of [["profile", "set", "dev", "sandbox.cpu", "8"], ["profile", "rm", "app"], ["profile", "rename", "app", "other"], ["team", "add", "bo@example.com"], ["team", "set", "sandbox.cpu", "8"]]) expect(m.run(args).exit, args.join(" ")).not.toBe(0)
    expect(await m.state.list("")).toEqual(before)
    expect(await Bun.file(m.file).text()).toBe(file)
  }, 60_000)

  test("a database that can't be read is said, with exit 1, and nothing is answered from the file", async () => {
    const m = await machine("unreadable")
    writeFileSync(m.db, "not a database ".repeat(100))
    rmSync(`${m.db}-wal`, { force: true })
    rmSync(`${m.db}-shm`, { force: true })
    for (const args of [["doctor", "--provider", "modal"], ["profile", "ls", "--json"], ["init"]]) {
      const got = m.run(args)
      expect([got.exit, got.out], args.join(" ")).toEqual([1, ""])
      expect(got.err, args.join(" ")).toContain("database (the file ")
    }
    const people = await machine("people-unreadable")
    await people.state.put("control/people", "{}")
    expect(people.run(["profile", "ls"])).toMatchObject({ exit: 1, out: "" })
  }, 60_000)

  test("not for anyone but the service's user, nor for a file that is more than the bootstrap", async () => {
    const m = await machine("others")
    const other = m.run(["profile", "ls"], { SBX_STATE_DIR: "/" })
    expect(other.exit).toBe(1)
    expect(other.err).toContain("only its service's user")
    // A configuration of one's own, with its own profile: its database is not asked.
    const own = await machine("own", `[defaults.modal]\nprofile = "mine"\n[profiles.dev.sandbox]\ncpu = 1\n`)
    const listed = own.run(["profile", "ls", "--json"])
    expect(listed.exit, listed.err).toBe(0)
    expect((listed.json().profiles as Array<{ name: string }>).map((one) => one.name)).toEqual(["dev"])
  }, 60_000)

  test("which commands those are", () => {
    for (const one of ["doctor", "ls", "inspect x", "plan x", "logs x", "profile ls", "profile show x", "profile settings x", "init", "sessions setup", "telemetry setup"]) expect(readsHere(one.split(" ")), one).toBe(true)
    for (const one of ["up x", "rm x", "profile set x a.b 1", "profile add x", "profile", "team add x", "team recover x", "serve", "aws-setup", "sessions reindex"]) expect(readsHere(one.split(" ")), one).toBe(false)
  })
})
